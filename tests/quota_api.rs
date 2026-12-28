use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, ETAG, IF_MATCH, RETRY_AFTER};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;
use traffic_governor::redis::BoxFuture;
use traffic_governor::{
    ApiErrorResponse, AppConfig, AppState, BackendEvalOutcome, Clock, DecisionSource,
    EvaluateDecision, FailureMode, ListRulesResponse, QuotaBackend, QuotaBackendError, QuotaEngine,
    RedisCheckError, RedisHealthProbe, RuleRecord, UpsertRuleResponse, build_router,
    serve_with_shutdown,
};

struct HealthyProbe;

impl RedisHealthProbe for HealthyProbe {
    fn ping(&self) -> BoxFuture<'_, Result<Duration, RedisCheckError>> {
        Box::pin(async { Ok(Duration::from_millis(1)) })
    }
}

struct FailingBackend {
    err: QuotaBackendError,
}

impl QuotaBackend for FailingBackend {
    fn evaluate<'a>(
        &'a self,
        _rule: &'a RuleRecord,
        _subject: &'a str,
        _cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        let err = self.err.clone();
        Box::pin(async move { Err(err) })
    }
}

struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(start_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(start_ms),
        }
    }

    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

fn config_with(overrides: &[(&str, &str)]) -> AppConfig {
    let vars: HashMap<&str, &str> = overrides.iter().copied().collect();
    AppConfig::from_map(&vars).expect("valid config")
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    if_match: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(etag) = if_match {
        builder = builder.header(IF_MATCH, etag);
    }

    let req = if let Some(json_body) = body {
        builder
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json_body).expect("serialize request"),
            ))
            .expect("build request")
    } else {
        builder.body(Body::empty()).expect("build empty request")
    };

    let resp = app
        .clone()
        .oneshot(req)
        .await
        .expect("router should respond");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let parsed: Value = serde_json::from_slice(&bytes).expect("valid JSON response");
    (status, headers, parsed)
}

#[tokio::test]
async fn rules_idempotency_conflict_and_cas_update() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_closed")]);
    let backend: Arc<dyn QuotaBackend> = Arc::new(FailingBackend {
        err: QuotaBackendError::Unavailable("not used".to_owned()),
    });
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        backend,
    ));

    let rule_v1 = json!({
        "id": "stripe-webhooks",
        "algorithm": {
            "type": "token_bucket",
            "capacity": 100,
            "refill_tokens": 50,
            "refill_interval_ms": 1000
        },
        "description": "Stripe ingress"
    });

    // 1. Initial creation -> 201 Created + ETag
    let (status, headers, body) =
        send_json(&app, Method::POST, "/v1/rules", Some(rule_v1.clone()), None).await;
    assert_eq!(status, StatusCode::CREATED);
    let created: UpsertRuleResponse = serde_json::from_value(body).expect("parse create response");
    assert!(created.created);
    assert!(!created.idempotent_replay);
    assert_eq!(created.rule.version, 1);
    assert_eq!(created.rule.effective_failure_mode, FailureMode::FailClosed);
    let etag_v1 = headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("ETag header must be set")
        .to_owned();
    assert_eq!(etag_v1, format!("\"{}\"", created.rule.spec_hash));

    // 2. Identical replay -> 200 OK (idempotent)
    let (status, _, body) = send_json(&app, Method::POST, "/v1/rules", Some(rule_v1), None).await;
    assert_eq!(status, StatusCode::OK);
    let replayed: UpsertRuleResponse = serde_json::from_value(body).expect("parse replay");
    assert!(!replayed.created);
    assert!(replayed.idempotent_replay);
    assert_eq!(replayed.rule.version, 1);
    assert_eq!(replayed.rule.spec_hash, created.rule.spec_hash);

    // 3. Conflicting spec without expected_spec_hash -> 409 Conflict
    let rule_v2 = json!({
        "id": "stripe-webhooks",
        "algorithm": {
            "type": "token_bucket",
            "capacity": 250,
            "refill_tokens": 50,
            "refill_interval_ms": 1000
        },
        "description": "Stripe ingress"
    });
    let (status, _, body) =
        send_json(&app, Method::POST, "/v1/rules", Some(rule_v2.clone()), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let conflict: ApiErrorResponse = serde_json::from_value(body).expect("parse conflict");
    assert_eq!(conflict.error, "spec_hash_conflict");
    let details = conflict.details.expect("conflict details");
    assert_eq!(details["existing_spec_hash"], created.rule.spec_hash);
    assert_ne!(details["incoming_spec_hash"], created.rule.spec_hash);

    // 4. Stale If-Match -> 409 Conflict; matching If-Match -> 200 OK CAS update
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(rule_v2.clone()),
        Some("\"stale-hash\""),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, headers, body) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(rule_v2),
        Some(&etag_v1),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let updated: UpsertRuleResponse = serde_json::from_value(body).expect("parse update");
    assert!(!updated.created);
    assert!(!updated.idempotent_replay);
    assert_eq!(updated.rule.version, 2);
    assert_ne!(updated.rule.spec_hash, created.rule.spec_hash);
    assert_eq!(
        headers.get(ETAG).and_then(|v| v.to_str().ok()),
        Some(format!("\"{}\"", updated.rule.spec_hash).as_str())
    );
}

#[tokio::test]
async fn rules_list_get_and_validation_errors() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_closed")]);
    let backend: Arc<dyn QuotaBackend> = Arc::new(FailingBackend {
        err: QuotaBackendError::Unavailable("not used".to_owned()),
    });
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        backend,
    ));

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(json!({
            "id": "stripe-webhooks",
            "algorithm": {
                "type": "token_bucket",
                "capacity": 100,
                "refill_tokens": 50,
                "refill_interval_ms": 1000
            }
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, body) = send_json(&app, Method::GET, "/v1/rules", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let listed: ListRulesResponse = serde_json::from_value(body).expect("parse list");
    assert_eq!(listed.count, 1);
    assert_eq!(listed.rules[0].version, 1);
    assert_eq!(listed.default_failure_mode, FailureMode::FailClosed);

    let (status, _, body) =
        send_json(&app, Method::GET, "/v1/rules/stripe-webhooks", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let fetched: RuleRecord = serde_json::from_value(body).expect("parse rule");
    assert_eq!(fetched.id, "stripe-webhooks");

    let (status, _, _) = send_json(&app, Method::GET, "/v1/rules/does-not-exist", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let invalid = json!({
        "id": "bad-rule",
        "algorithm": {
            "type": "sliding_window",
            "limit": 0,
            "window_ms": 1000
        }
    });
    let (status, _, body) = send_json(&app, Method::POST, "/v1/rules", Some(invalid), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ApiErrorResponse = serde_json::from_value(body).expect("parse error");
    assert_eq!(err.error, "validation_error");
}

#[tokio::test]
async fn evaluate_enforces_default_fail_closed_on_redis_outage() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_closed")]);
    let backend: Arc<dyn QuotaBackend> = Arc::new(FailingBackend {
        err: QuotaBackendError::Unavailable("connection refused".to_owned()),
    });
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        backend,
    ));

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(json!({
            "id": "rule-default-closed",
            "algorithm": {
                "type": "token_bucket",
                "capacity": 10,
                "refill_tokens": 5,
                "refill_interval_ms": 1000
            }
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, headers, body) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({
            "rule_id": "rule-default-closed",
            "subject": "tenant-1",
            "cost": 1
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers.get(RETRY_AFTER).unwrap(), "1");
    assert_eq!(headers.get("x-ratelimit-limit").unwrap(), "10");
    assert_eq!(headers.get("x-ratelimit-remaining").unwrap(), "0");
    assert_eq!(
        headers.get("x-traffic-governor-source").unwrap(),
        "fail_closed"
    );
    assert_eq!(headers.get("x-traffic-governor-degraded").unwrap(), "true");
    let decision: EvaluateDecision = serde_json::from_value(body).expect("parse decision");
    assert!(!decision.allowed);
    assert!(decision.degraded);
    assert_eq!(decision.source, DecisionSource::FailClosed);
    assert_eq!(decision.failure_mode, FailureMode::FailClosed);
}

#[tokio::test]
async fn evaluate_enforces_per_rule_fail_open_fallback_and_refill_on_redis_outage() {
    let config = config_with(&[
        ("QUOTA_DEFAULT_FAILURE_MODE", "fail_closed"),
        ("FALLBACK_MAX_ENTRIES", "64"),
        ("FALLBACK_CAPACITY_RATIO_PCT", "100"),
    ]);
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let backend: Arc<dyn QuotaBackend> = Arc::new(FailingBackend {
        err: QuotaBackendError::Unavailable("connection refused".to_owned()),
    });
    let engine = QuotaEngine::with_clock(&config.quota, backend, clock.clone());
    let app = build_router(AppState::with_quota_engine(
        config,
        Arc::new(HealthyProbe),
        engine,
    ));

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(json!({
            "id": "rule-explicit-open",
            "algorithm": {
                "type": "token_bucket",
                "capacity": 2,
                "refill_tokens": 1,
                "refill_interval_ms": 1000
            },
            "failure_mode": "fail_open"
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    for expected_remaining in [1_u64, 0] {
        let (status, headers, body) = send_json(
            &app,
            Method::POST,
            "/v1/evaluate",
            Some(json!({
                "rule_id": "rule-explicit-open",
                "subject": "tenant-1",
                "cost": 1
            })),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(RETRY_AFTER).is_none());
        assert_eq!(
            headers.get("x-ratelimit-remaining").unwrap(),
            &expected_remaining.to_string()
        );
        assert_eq!(
            headers.get("x-traffic-governor-source").unwrap(),
            "memory_fallback"
        );
        assert_eq!(headers.get("x-traffic-governor-degraded").unwrap(), "true");
        let dec: EvaluateDecision = serde_json::from_value(body).expect("parse decision");
        assert!(dec.allowed);
        assert!(dec.degraded);
        assert_eq!(dec.source, DecisionSource::MemoryFallback);
    }

    let (status, headers, body) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({
            "rule_id": "rule-explicit-open",
            "subject": "tenant-1",
            "cost": 1
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(headers.get(RETRY_AFTER).unwrap(), "1");
    assert_eq!(headers.get("x-ratelimit-remaining").unwrap(), "0");
    let denied: EvaluateDecision = serde_json::from_value(body).expect("parse denied");
    assert!(!denied.allowed);
    assert!(denied.degraded);
    assert_eq!(denied.source, DecisionSource::MemoryFallback);
    assert_eq!(denied.retry_after_ms, 1_000);

    clock.advance(1_000);
    let (status, _, body) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({
            "rule_id": "rule-explicit-open",
            "subject": "tenant-1",
            "cost": 1
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let recovered: EvaluateDecision = serde_json::from_value(body).expect("parse recovered");
    assert!(recovered.allowed);
}

#[tokio::test]
async fn evaluate_enforces_default_fail_open_and_per_rule_fail_closed_on_timeout() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_open")]);
    let backend: Arc<dyn QuotaBackend> = Arc::new(FailingBackend {
        err: QuotaBackendError::Timeout { timeout_ms: 250 },
    });
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        backend,
    ));

    // Rule inheriting default fail_open
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(json!({
            "id": "sw-default-open",
            "algorithm": {
                "type": "sliding_window",
                "limit": 1,
                "window_ms": 5000
            }
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Rule explicitly overriding to fail_closed
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(json!({
            "id": "sw-explicit-closed",
            "algorithm": {
                "type": "sliding_window",
                "limit": 10,
                "window_ms": 5000
            },
            "failure_mode": "fail_closed"
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Default fail_open allows first request via fallback, denies second with 429
    let (s1, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({ "rule_id": "sw-default-open", "subject": "user-a" })),
        None,
    )
    .await;
    assert_eq!(s1, StatusCode::OK);

    let (s2, h2, _) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({ "rule_id": "sw-default-open", "subject": "user-a" })),
        None,
    )
    .await;
    assert_eq!(s2, StatusCode::TOO_MANY_REQUESTS);
    assert!(h2.get(RETRY_AFTER).is_some());

    // Explicit fail_closed returns 503 immediately on timeout
    let (s3, h3, body3) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({ "rule_id": "sw-explicit-closed", "subject": "user-a" })),
        None,
    )
    .await;
    assert_eq!(s3, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h3.get("x-traffic-governor-source").unwrap(), "fail_closed");
    let dec3: EvaluateDecision = serde_json::from_value(body3).expect("parse fail_closed");
    assert!(!dec3.allowed);
    assert_eq!(dec3.failure_mode, FailureMode::FailClosed);

    // Unknown rule -> 404, zero cost -> 400
    let (s4, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({ "rule_id": "unknown-rule", "subject": "user-a" })),
        None,
    )
    .await;
    assert_eq!(s4, StatusCode::NOT_FOUND);

    let (s5, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({ "rule_id": "sw-default-open", "subject": "user-a", "cost": 0 })),
        None,
    )
    .await;
    assert_eq!(s5, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn fallback_concurrency_burst_has_no_overspend() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_open")]);
    let backend: Arc<dyn QuotaBackend> = Arc::new(FailingBackend {
        err: QuotaBackendError::Unavailable("redis offline".to_owned()),
    });
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        backend,
    ));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let addr = listener.local_addr().expect("local addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(serve_with_shutdown(
        listener,
        app,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(5),
    ));

    let client = reqwest::Client::new();
    let base_url = format!("http://{addr}");

    let create_resp = client
        .post(format!("{base_url}/v1/rules"))
        .json(&json!({
            "id": "burst-fallback-rule",
            "algorithm": {
                "type": "token_bucket",
                "capacity": 15,
                "refill_tokens": 1,
                "refill_interval_ms": 60_000
            },
            "failure_mode": "fail_open"
        }))
        .send()
        .await
        .expect("create rule");
    assert_eq!(create_resp.status(), reqwest::StatusCode::CREATED);

    let mut handles = Vec::with_capacity(64);
    for _ in 0..64 {
        let c = client.clone();
        let url = format!("{base_url}/v1/evaluate");
        handles.push(tokio::spawn(async move {
            let resp = c
                .post(url)
                .json(&json!({
                    "rule_id": "burst-fallback-rule",
                    "subject": "shared-tenant",
                    "cost": 1
                }))
                .send()
                .await
                .expect("evaluate request");
            let status = resp.status();
            let has_retry_after = resp.headers().contains_key("retry-after");
            (status, has_retry_after)
        }));
    }

    let mut allowed = 0_usize;
    let mut denied = 0_usize;
    for handle in handles {
        let (status, has_retry_after) = handle.await.expect("join task");
        match status {
            reqwest::StatusCode::OK => allowed += 1,
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                assert!(has_retry_after, "429 must include Retry-After header");
                denied += 1;
            }
            other => panic!("unexpected status code under burst: {other}"),
        }
    }

    assert_eq!(
        allowed, 15,
        "must allow exactly capacity=15 with zero overspend"
    );
    assert_eq!(denied, 49, "remaining 49 requests must receive 429");

    let _ = shutdown_tx.send(());
    server
        .await
        .expect("server join")
        .expect("clean server shutdown");
}
