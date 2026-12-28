use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{RwLock, oneshot};
use tower::ServiceExt;
use traffic_governor::redis::BoxFuture;
use traffic_governor::{
    AppConfig, AppState, BackendEvalOutcome, Clock, DecisionSource, DimensionKey, EvaluateDecision,
    FailureMode, LeaseAcquireParams, LeaseBackend, LeaseDecision, LiveRedisProbe, QuotaAlgorithm,
    QuotaBackend, QuotaBackendError, QuotaEngine, RedisCheckError, RedisHealthProbe,
    RedisLeaseBackend, ReleaseLeaseResponse, RuleRecord, RuleSpec, UnavailableLeaseBackend,
    UpsertRuleResponse, build_router, serve_with_shutdown,
};

static LEASE_SCRIPT_LOCK: LazyLock<RwLock<()>> = LazyLock::new(|| RwLock::new(()));

struct HealthyProbe;

impl RedisHealthProbe for HealthyProbe {
    fn ping(&self) -> BoxFuture<'_, Result<Duration, RedisCheckError>> {
        Box::pin(async { Ok(Duration::from_millis(1)) })
    }
}

struct UnavailableQuota;

impl QuotaBackend for UnavailableQuota {
    fn evaluate<'a>(
        &'a self,
        _rule: &'a RuleRecord,
        _subject: &'a str,
        _cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        Box::pin(async { Err(QuotaBackendError::Unavailable("redis offline".to_owned())) })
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
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let builder = Request::builder().method(method).uri(uri);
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

    let resp = app.clone().oneshot(req).await.expect("router respond");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let parsed: Value = serde_json::from_slice(&bytes).expect("valid JSON");
    (status, headers, parsed)
}

fn live_redis_url() -> String {
    std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6381/0".to_owned())
}

fn unique_prefix(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("tg_p3_{label}_{nanos}")
}

async fn spawn_live_server(
    prefix: &str,
) -> (
    String,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let redis_url = live_redis_url();
    let config = config_with(&[
        ("REDIS_URL", redis_url.as_str()),
        ("REDIS_KEY_PREFIX", prefix),
        ("REDIS_EVAL_TIMEOUT_MS", "2000"),
    ]);
    let probe = Arc::new(LiveRedisProbe::new(&config.redis).expect("valid redis URL"));
    probe.warm_up().await;

    let app = build_router(AppState::from_live_redis(config, probe));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(serve_with_shutdown(
        listener,
        app,
        async move {
            let _ = rx.await;
        },
        Duration::from_secs(5),
    ));
    (format!("http://{addr}"), tx, handle)
}

#[tokio::test]
async fn multidimensional_composite_key_and_cost_weight_precedence() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_open")]);
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        Arc::new(UnavailableQuota),
    ));

    let rule_unsorted = json!({
        "id": "ai-webhook-composite",
        "algorithm": { "type": "token_bucket", "capacity": 20, "refill_tokens": 1, "refill_interval_ms": 60_000 },
        "dimensions": ["webhook_event_type", "route", "tenant"],
        "key_strategy": "composite",
        "cost_weights": {
            "tenant": { "acme": 2 },
            "route": { "/v1/webhooks/ai": 5 },
            "webhook_event_type": { "ai.batch.completed": 8 },
            "combination": "highest_precedence"
        },
        "failure_mode": "fail_open"
    });
    let (status, _, body) = send_json(&app, Method::POST, "/v1/rules", Some(rule_unsorted)).await;
    assert_eq!(status, StatusCode::CREATED);
    let created: UpsertRuleResponse = serde_json::from_value(body).expect("parse rule");
    assert_eq!(
        created.rule.dimensions,
        vec![
            DimensionKey::Tenant,
            DimensionKey::Route,
            DimensionKey::WebhookEventType
        ]
    );

    // Replaying with canonical order produces identical spec_hash (200 idempotent replay).
    let rule_canonical = json!({
        "id": "ai-webhook-composite",
        "algorithm": { "type": "token_bucket", "capacity": 20, "refill_tokens": 1, "refill_interval_ms": 60_000 },
        "dimensions": ["tenant", "route", "webhook_event_type"],
        "key_strategy": "composite",
        "cost_weights": {
            "tenant": { "acme": 2 },
            "route": { "/v1/webhooks/ai": 5 },
            "webhook_event_type": { "ai.batch.completed": 8 },
            "combination": "highest_precedence"
        },
        "failure_mode": "fail_open"
    });
    let (status, _, body) = send_json(&app, Method::POST, "/v1/rules", Some(rule_canonical)).await;
    assert_eq!(status, StatusCode::OK);
    let replay: UpsertRuleResponse = serde_json::from_value(body).expect("parse replay");
    assert!(replay.idempotent_replay && replay.rule.spec_hash == created.rule.spec_hash);

    // webhook_event_type weight (8) beats route (5) and tenant (2) -> cost = 2 * 8 = 16.
    let (status, _, body) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({
            "rule_id": "ai-webhook-composite",
            "dimensions": {
                "tenant": "acme",
                "route": "/v1/webhooks/ai",
                "webhook_event_type": "ai.batch.completed"
            },
            "cost": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dec: EvaluateDecision = serde_json::from_value(body).expect("parse decision");
    assert_eq!(
        dec.subject,
        "tenant=acme|route=/v1/webhooks/ai|webhook_event_type=ai.batch.completed"
    );
    assert_eq!((dec.base_cost, dec.cost, dec.remaining), (2, 16, 4));
    assert_eq!(dec.matched_weights.len(), 3);
    assert_eq!(
        dec.matched_weights[0].dimension,
        DimensionKey::WebhookEventType
    );

    // Missing required dimension returns 400 Bad Request.
    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({
            "rule_id": "ai-webhook-composite",
            "dimensions": { "tenant": "acme", "route": "/v1/webhooks/ai" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn multidimensional_first_present_precedence_isolates_buckets() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_open")]);
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        Arc::new(UnavailableQuota),
    ));

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(json!({
            "id": "auth-fallback-precedence",
            "algorithm": {
                "type": "sliding_window",
                "limit": 1,
                "window_ms": 60_000
            },
            "dimensions": ["api_key", "tenant", "ip"],
            "key_strategy": "first_present",
            "failure_mode": "fail_open"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Request with api_key + ip keys by api_key.
    let (s1, _, b1) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({
            "rule_id": "auth-fallback-precedence",
            "dimensions": { "api_key": "sk_1", "ip": "198.51.100.7" }
        })),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    let d1: EvaluateDecision = serde_json::from_value(b1).expect("d1");
    assert_eq!(d1.subject, "api_key=sk_1");

    // Same api_key hits 429, while unauthenticated request from same IP uses distinct ip= bucket!
    let (s2, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({
            "rule_id": "auth-fallback-precedence",
            "dimensions": { "api_key": "sk_1", "ip": "198.51.100.7" }
        })),
    )
    .await;
    assert_eq!(s2, StatusCode::TOO_MANY_REQUESTS);

    let (s3, _, b3) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({
            "rule_id": "auth-fallback-precedence",
            "dimensions": { "ip": "198.51.100.7" }
        })),
    )
    .await;
    assert_eq!(s3, StatusCode::OK);
    let d3: EvaluateDecision = serde_json::from_value(b3).expect("d3");
    assert_eq!(d3.subject, "ip=198.51.100.7");
}

#[tokio::test]
async fn per_rule_shadow_mode_computes_decisions_without_enforcing_429() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_open")]);
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        Arc::new(UnavailableQuota),
    ));

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(json!({
            "id": "shadow-rule",
            "algorithm": {
                "type": "token_bucket",
                "capacity": 2,
                "refill_tokens": 1,
                "refill_interval_ms": 60_000
            },
            "shadow_mode": true,
            "failure_mode": "fail_open"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    for expected_rem in [1_u64, 0] {
        let (st, hdrs, body) = send_json(
            &app,
            Method::POST,
            "/v1/evaluate",
            Some(json!({ "rule_id": "shadow-rule", "subject": "t1" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdrs.get("x-traffic-governor-shadow").unwrap(), "true");
        assert_eq!(hdrs.get("x-traffic-governor-enforced").unwrap(), "false");
        assert_eq!(hdrs.get("x-traffic-governor-would-allow").unwrap(), "true");
        let dec: EvaluateDecision = serde_json::from_value(body).expect("dec");
        assert!(dec.allowed && dec.would_allow && dec.shadow && !dec.enforced);
        assert_eq!(dec.remaining, expected_rem);
    }

    // 3rd request crosses shadow threshold: returns 200 OK (never 429) with would_allow=false!
    let (st, hdrs, body) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({ "rule_id": "shadow-rule", "subject": "t1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(hdrs.get(RETRY_AFTER).is_none());
    assert_eq!(hdrs.get("x-traffic-governor-shadow").unwrap(), "true");
    assert_eq!(hdrs.get("x-traffic-governor-enforced").unwrap(), "false");
    assert_eq!(hdrs.get("x-traffic-governor-would-allow").unwrap(), "false");
    assert!(hdrs.get("x-traffic-governor-would-retry-after").is_some());
    let dec: EvaluateDecision = serde_json::from_value(body).expect("shadow denied");
    assert!(dec.allowed);
    assert!(!dec.would_allow);
    assert!(dec.shadow);
    assert!(!dec.enforced);
    assert_eq!(dec.remaining, 0);
}

#[tokio::test]
async fn per_request_shadow_dry_run_does_not_consume_enforced_quota() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_open")]);
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        Arc::new(UnavailableQuota),
    ));

    let (status, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(json!({
            "id": "enforced-rule",
            "algorithm": {
                "type": "token_bucket",
                "capacity": 1,
                "refill_tokens": 1,
                "refill_interval_ms": 60_000
            },
            "failure_mode": "fail_open"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Dry-run and per-request shadow probes must not spend the single live token.
    for payload in [
        json!({ "rule_id": "enforced-rule", "subject": "t1", "dry_run": true }),
        json!({ "rule_id": "enforced-rule", "subject": "t1", "shadow": true }),
    ] {
        let (st, hdrs, body) = send_json(&app, Method::POST, "/v1/evaluate", Some(payload)).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdrs.get("x-traffic-governor-shadow").unwrap(), "true");
        assert_eq!(hdrs.get("x-traffic-governor-would-allow").unwrap(), "true");
        let dec: EvaluateDecision = serde_json::from_value(body).expect("dec");
        assert!(dec.allowed && dec.would_allow && dec.shadow && !dec.enforced);
    }

    // Real enforced call still succeeds using the untouched live token, then 2nd enforced gets 429.
    let (s_live1, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({ "rule_id": "enforced-rule", "subject": "t1" })),
    )
    .await;
    assert_eq!(s_live1, StatusCode::OK);

    let (s_live2, hdrs2, _) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({ "rule_id": "enforced-rule", "subject": "t1" })),
    )
    .await;
    assert_eq!(s_live2, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdrs2.get(RETRY_AFTER).is_some());

    // Per-request shadow probe against exhausted live bucket returns 200 OK with would_allow=false!
    let (s_shadow, hdrs_s, body_s) = send_json(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(json!({ "rule_id": "enforced-rule", "subject": "t1", "shadow": true })),
    )
    .await;
    assert_eq!(s_shadow, StatusCode::OK);
    assert!(hdrs_s.get(RETRY_AFTER).is_none());
    assert_eq!(
        hdrs_s.get("x-traffic-governor-would-allow").unwrap(),
        "false"
    );
    let dec_s: EvaluateDecision = serde_json::from_value(body_s).expect("dec_s");
    assert!(dec_s.allowed && !dec_s.would_allow && dec_s.shadow);
}

#[tokio::test]
async fn lease_fallback_fail_closed_rejects_with_503() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_closed")]);
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let engine = QuotaEngine::with_backends(
        &config.quota,
        Arc::new(UnavailableQuota),
        Arc::new(UnavailableLeaseBackend::new("redis offline")),
        clock,
    );
    let app = build_router(AppState::with_quota_engine(
        config,
        Arc::new(HealthyProbe),
        engine,
    ));

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(json!({
            "id": "lease-closed",
            "algorithm": { "type": "token_bucket", "capacity": 10, "refill_tokens": 1, "refill_interval_ms": 1000 },
            "max_concurrency": 2,
            "failure_mode": "fail_closed"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, hdrs, body) = send_json(
        &app,
        Method::POST,
        "/v1/leases/acquire",
        Some(json!({ "rule_id": "lease-closed", "subject": "worker-pool" })),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hdrs.get(RETRY_AFTER).unwrap(), "1");
    let closed_dec: LeaseDecision = serde_json::from_value(body).expect("closed_dec");
    assert!(!closed_dec.acquired && closed_dec.source == DecisionSource::FailClosed);
}

#[tokio::test]
async fn lease_fallback_fail_open_enforces_cap_release_and_ttl_reclaim() {
    let config = config_with(&[("QUOTA_DEFAULT_FAILURE_MODE", "fail_closed")]);
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let engine = QuotaEngine::with_backends(
        &config.quota,
        Arc::new(UnavailableQuota),
        Arc::new(UnavailableLeaseBackend::new("redis offline")),
        clock.clone(),
    );
    let app = build_router(AppState::with_quota_engine(
        config,
        Arc::new(HealthyProbe),
        engine,
    ));

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/v1/rules",
        Some(json!({
            "id": "lease-open",
            "algorithm": { "type": "token_bucket", "capacity": 10, "refill_tokens": 1, "refill_interval_ms": 1000 },
            "max_concurrency": 2,
            "default_lease_ttl_ms": 500,
            "failure_mode": "fail_open"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let acq = |owner: &str| {
        let app = app.clone();
        let owner = owner.to_owned();
        async move {
            send_json(
                &app,
                Method::POST,
                "/v1/leases/acquire",
                Some(json!({ "rule_id": "lease-open", "subject": "pool-a", "owner": owner })),
            )
            .await
        }
    };

    let (s1, h1, b1) = acq("w1").await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(h1.get("x-concurrency-inflight").unwrap(), "1");
    let l1_id = serde_json::from_value::<LeaseDecision>(b1)
        .expect("l1")
        .lease_id
        .expect("lease 1 id");

    assert_eq!(acq("w2").await.0, StatusCode::OK);

    let (s3, h3, b3) = acq("w3").await;
    assert_eq!(s3, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(h3.get(RETRY_AFTER).unwrap(), "1");
    assert_eq!(
        serde_json::from_value::<LeaseDecision>(b3)
            .expect("l3")
            .retry_after_ms,
        500
    );

    clock.advance(500);
    let (s4, _, b4) = acq("w4").await;
    assert_eq!(s4, StatusCode::OK);
    let l4: LeaseDecision = serde_json::from_value(b4).expect("l4");
    assert_eq!((l4.reclaimed_expired, l4.in_flight), (2, 1));
    let l4_id = l4.lease_id.expect("lease 4 id");

    let (r_exp, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/leases/{l1_id}/release"),
        None,
    )
    .await;
    assert_eq!(r_exp, StatusCode::NOT_FOUND);

    let (r_ok, _, rb) = send_json(
        &app,
        Method::POST,
        &format!("/v1/leases/{l4_id}/release"),
        None,
    )
    .await;
    assert_eq!(r_ok, StatusCode::OK);
    let rel: ReleaseLeaseResponse = serde_json::from_value(rb).expect("rel");
    assert!(rel.released && rel.in_flight == 0);

    let (r_dup, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/v1/leases/{l4_id}/release"),
        None,
    )
    .await;
    assert_eq!(r_dup, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn live_redis_multidimensional_weights_and_shadow_dry_run() {
    let _guard = LEASE_SCRIPT_LOCK.read().await;
    let prefix = unique_prefix("dims_shadow");
    let (base_url, shutdown_tx, server) = spawn_live_server(&prefix).await;
    let client = reqwest::Client::new();

    // Enforced multi-dimensional weighted rule.
    let create = client
        .post(format!("{base_url}/v1/rules"))
        .json(&json!({
            "id": "live-multi-dim",
            "algorithm": {
                "type": "token_bucket",
                "capacity": 10,
                "refill_tokens": 1,
                "refill_interval_ms": 60_000
            },
            "dimensions": ["tenant", "api_key", "ip", "route", "webhook_event_type"],
            "key_strategy": "composite",
            "cost_weights": {
                "route": { "/v1/ai/hook": 3 },
                "webhook_event_type": { "ai.heavy": 6 },
                "combination": "highest_precedence"
            }
        }))
        .send()
        .await
        .expect("create rule");
    assert_eq!(create.status(), reqwest::StatusCode::CREATED);

    let dims = json!({
        "tenant": "acme",
        "api_key": "k_prod_1",
        "ip": "203.0.113.5",
        "route": "/v1/ai/hook",
        "webhook_event_type": "ai.heavy"
    });

    // Dry-run against Redis Lua must NOT mutate bucket.
    let dry = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({
            "rule_id": "live-multi-dim",
            "dimensions": dims,
            "dry_run": true
        }))
        .send()
        .await
        .expect("dry run");
    assert_eq!(dry.status(), reqwest::StatusCode::OK);
    assert_eq!(
        dry.headers().get("x-traffic-governor-shadow").unwrap(),
        "true"
    );
    let dry_dec: EvaluateDecision = dry.json().await.expect("dry_dec");
    assert!(dry_dec.allowed && dry_dec.would_allow && dry_dec.cost == 6 && dry_dec.remaining == 4);

    // Live request spends 6 of 10 tokens (remaining = 4).
    let live1 = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({ "rule_id": "live-multi-dim", "dimensions": dims }))
        .send()
        .await
        .expect("live 1");
    assert_eq!(live1.status(), reqwest::StatusCode::OK);
    let d1: EvaluateDecision = live1.json().await.expect("d1");
    assert_eq!(d1.source, DecisionSource::Redis);
    assert_eq!(d1.cost, 6);
    assert_eq!(d1.remaining, 4);

    // Shadow probe when remaining (4) < cost (6) returns 200 OK with would_allow=false!
    let shadow_hit = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({
            "rule_id": "live-multi-dim",
            "dimensions": dims,
            "shadow": true
        }))
        .send()
        .await
        .expect("shadow hit");
    assert_eq!(shadow_hit.status(), reqwest::StatusCode::OK);
    assert_eq!(
        shadow_hit
            .headers()
            .get("x-traffic-governor-would-allow")
            .unwrap(),
        "false"
    );
    assert!(shadow_hit.headers().get("retry-after").is_none());
    let ds: EvaluateDecision = shadow_hit.json().await.expect("ds");
    assert!(ds.allowed && !ds.would_allow && ds.shadow && !ds.enforced);

    // Enforced 2nd live call returns 429 Too Many Requests.
    let live2 = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({ "rule_id": "live-multi-dim", "dimensions": dims }))
        .send()
        .await
        .expect("live 2");
    assert_eq!(live2.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    let _ = shutdown_tx.send(());
    server.await.expect("join").expect("shutdown");
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn live_redis_lease_acquire_release_and_ttl_reclaim() {
    let _guard = LEASE_SCRIPT_LOCK.read().await;
    let prefix = unique_prefix("lease_lifecycle");
    let (base_url, shutdown_tx, server) = spawn_live_server(&prefix).await;
    let client = reqwest::Client::new();

    let create = client
        .post(format!("{base_url}/v1/rules"))
        .json(&json!({
            "id": "webhook-workers",
            "algorithm": { "type": "token_bucket", "capacity": 100, "refill_tokens": 10, "refill_interval_ms": 1000 },
            "max_concurrency": 2,
            "default_lease_ttl_ms": 200
        }))
        .send()
        .await
        .expect("create rule");
    assert_eq!(create.status(), reqwest::StatusCode::CREATED);

    let a1: LeaseDecision = client
        .post(format!("{base_url}/v1/leases/acquire"))
        .json(&json!({ "rule_id": "webhook-workers", "subject": "tenant:slow", "owner": "w1" }))
        .send()
        .await
        .expect("a1")
        .json()
        .await
        .expect("a1 json");
    assert!(a1.acquired && a1.in_flight == 1 && a1.remaining == 1);
    let id1 = a1.lease_id.expect("id1");

    let a2: LeaseDecision = client
        .post(format!("{base_url}/v1/leases/acquire"))
        .json(&json!({ "rule_id": "webhook-workers", "subject": "tenant:slow", "owner": "w2" }))
        .send()
        .await
        .expect("a2")
        .json()
        .await
        .expect("a2 json");
    assert!(a2.acquired && a2.in_flight == 2 && a2.remaining == 0);

    // 3rd acquire rejected with 429 + Retry-After
    let a3_resp = client
        .post(format!("{base_url}/v1/leases/acquire"))
        .json(&json!({ "rule_id": "webhook-workers", "subject": "tenant:slow", "owner": "w3" }))
        .send()
        .await
        .expect("a3");
    assert_eq!(a3_resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert!(a3_resp.headers().contains_key("retry-after"));

    // Release lease 1 -> frees slot immediately
    let rel_resp = client
        .post(format!("{base_url}/v1/leases/{id1}/release"))
        .send()
        .await
        .expect("release 1");
    assert_eq!(rel_resp.status(), reqwest::StatusCode::OK);
    let rel: ReleaseLeaseResponse = rel_resp.json().await.expect("rel json");
    assert!(rel.released && rel.in_flight == 1 && rel.source == DecisionSource::Redis);

    // Double release -> 404 Not Found
    let dup = client
        .post(format!("{base_url}/v1/leases/{id1}/release"))
        .send()
        .await
        .expect("dup release");
    assert_eq!(dup.status(), reqwest::StatusCode::NOT_FOUND);

    // Acquire new lease to fill both slots, then let BOTH expire without release (slow crashed workers).
    let a4: LeaseDecision = client
        .post(format!("{base_url}/v1/leases/acquire"))
        .json(&json!({ "rule_id": "webhook-workers", "subject": "tenant:slow", "ttl_ms": 180 }))
        .send()
        .await
        .expect("a4")
        .json()
        .await
        .expect("a4 json");
    assert!(a4.acquired && a4.in_flight == 2);
    let expired_id = a4.lease_id.expect("expired_id");

    tokio::time::sleep(Duration::from_millis(250)).await;

    // Next acquire automatically reclaims expired leases from Redis!
    let a5: LeaseDecision = client
        .post(format!("{base_url}/v1/leases/acquire"))
        .json(&json!({ "rule_id": "webhook-workers", "subject": "tenant:slow", "ttl_ms": 1000 }))
        .send()
        .await
        .expect("a5")
        .json()
        .await
        .expect("a5 json");
    assert!(a5.acquired);
    assert_eq!(a5.reclaimed_expired, 2);
    assert_eq!(a5.in_flight, 1);

    // Attempting to release already-expired lease returns 404.
    let exp_rel = client
        .post(format!("{base_url}/v1/leases/{expired_id}/release"))
        .send()
        .await
        .expect("expired release");
    assert_eq!(exp_rel.status(), reqwest::StatusCode::NOT_FOUND);

    let _ = shutdown_tx.send(());
    server.await.expect("join").expect("shutdown");
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn live_redis_racing_lease_acquirers_zero_oversubscription() {
    let _guard = LEASE_SCRIPT_LOCK.read().await;
    let prefix = unique_prefix("lease_race");
    let (base_url, shutdown_tx, server) = spawn_live_server(&prefix).await;
    let client = reqwest::Client::new();

    let create = client
        .post(format!("{base_url}/v1/rules"))
        .json(&json!({
            "id": "race-workers",
            "algorithm": { "type": "token_bucket", "capacity": 100, "refill_tokens": 10, "refill_interval_ms": 1000 },
            "max_concurrency": 7,
            "default_lease_ttl_ms": 5000
        }))
        .send()
        .await
        .expect("create rule");
    assert_eq!(create.status(), reqwest::StatusCode::CREATED);

    // 60 concurrent racing acquirers against max_concurrency=7.
    let mut handles = Vec::with_capacity(60);
    for i in 0..60 {
        let c = client.clone();
        let url = format!("{base_url}/v1/leases/acquire");
        handles.push(tokio::spawn(async move {
            let resp = c
                .post(url)
                .json(&json!({
                    "rule_id": "race-workers",
                    "subject": "shared-ai-worker",
                    "owner": format!("worker-{i}")
                }))
                .send()
                .await
                .expect("race acquire");
            let status = resp.status();
            let has_retry_after = resp.headers().contains_key("retry-after");
            let body: LeaseDecision = resp.json().await.expect("parse lease");
            (status, has_retry_after, body)
        }));
    }

    let mut acquired_ids = HashSet::new();
    let mut denied = 0_usize;
    for h in handles {
        let (status, has_retry_after, dec) = h.await.expect("join");
        assert_eq!(dec.source, DecisionSource::Redis);
        match status {
            reqwest::StatusCode::OK => {
                assert!(dec.acquired);
                assert!(acquired_ids.insert(dec.lease_id.expect("lease_id")));
            }
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                assert!(!dec.acquired && has_retry_after);
                denied += 1;
            }
            other => panic!("unexpected status: {other}"),
        }
    }

    assert_eq!(
        acquired_ids.len(),
        7,
        "exact 7 leases acquired with zero oversubscription"
    );
    assert_eq!(denied, 53, "exact 53 denials under 60-way race");

    // Release all 7 concurrently and verify capacity returns to full.
    let mut rel_handles = Vec::new();
    for id in acquired_ids {
        let c = client.clone();
        let url = format!("{base_url}/v1/leases/{id}/release");
        rel_handles.push(tokio::spawn(async move {
            c.post(url).send().await.expect("release").status()
        }));
    }
    for rh in rel_handles {
        assert_eq!(rh.await.expect("join rel"), reqwest::StatusCode::OK);
    }

    let after: LeaseDecision = client
        .post(format!("{base_url}/v1/leases/acquire"))
        .json(&json!({ "rule_id": "race-workers", "subject": "shared-ai-worker" }))
        .send()
        .await
        .expect("after release")
        .json()
        .await
        .expect("after json");
    assert!(after.acquired && after.in_flight == 1 && after.remaining == 6);

    let _ = shutdown_tx.send(());
    server.await.expect("join").expect("shutdown");
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn live_redis_racing_lease_acquirers_after_ttl_expiry_reclaim() {
    let _guard = LEASE_SCRIPT_LOCK.read().await;
    let prefix = unique_prefix("lease_reclaim_race");
    let (base_url, shutdown_tx, server) = spawn_live_server(&prefix).await;
    let client = reqwest::Client::new();

    let create = client
        .post(format!("{base_url}/v1/rules"))
        .json(&json!({
            "id": "reclaim-race",
            "algorithm": { "type": "token_bucket", "capacity": 100, "refill_tokens": 10, "refill_interval_ms": 1000 },
            "max_concurrency": 5,
            "default_lease_ttl_ms": 180
        }))
        .send()
        .await
        .expect("create rule");
    assert_eq!(create.status(), reqwest::StatusCode::CREATED);

    // Exhaust all 5 slots and intentionally never release them.
    for _ in 0..5 {
        let resp = client
            .post(format!("{base_url}/v1/leases/acquire"))
            .json(&json!({ "rule_id": "reclaim-race", "subject": "hung-workers" }))
            .send()
            .await
            .expect("seed acquire");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    tokio::time::sleep(Duration::from_millis(240)).await;

    // 40 concurrent acquirers race right after TTL expiry: exactly 5 win and total reclaimed == 5.
    let mut handles = Vec::with_capacity(40);
    for _ in 0..40 {
        let c = client.clone();
        let url = format!("{base_url}/v1/leases/acquire");
        handles.push(tokio::spawn(async move {
            let resp = c
                .post(url)
                .json(&json!({
                    "rule_id": "reclaim-race",
                    "subject": "hung-workers",
                    "ttl_ms": 5000
                }))
                .send()
                .await
                .expect("reclaim acquire");
            let status = resp.status();
            let dec: LeaseDecision = resp.json().await.expect("parse dec");
            (status, dec)
        }));
    }

    let mut acquired = 0_usize;
    let mut denied = 0_usize;
    let mut total_reclaimed = 0_u64;
    for h in handles {
        let (status, dec) = h.await.expect("join");
        total_reclaimed += dec.reclaimed_expired;
        match status {
            reqwest::StatusCode::OK => acquired += 1,
            reqwest::StatusCode::TOO_MANY_REQUESTS => denied += 1,
            other => panic!("unexpected status: {other}"),
        }
    }

    assert_eq!(acquired, 5, "exact 5 winners after TTL reclaim race");
    assert_eq!(denied, 35);
    assert_eq!(total_reclaimed, 5, "all 5 expired leases reclaimed cleanly");

    let _ = shutdown_tx.send(());
    server.await.expect("join").expect("shutdown");
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn live_redis_lease_evalsha_reloads_after_script_flush() {
    let _flush_guard = LEASE_SCRIPT_LOCK.write().await;
    let prefix = unique_prefix("lease_noscript");
    let redis_url = live_redis_url();
    let config = config_with(&[
        ("REDIS_URL", redis_url.as_str()),
        ("REDIS_KEY_PREFIX", prefix.as_str()),
        ("REDIS_EVAL_TIMEOUT_MS", "2000"),
    ]);

    let client = redis::Client::open(config.redis.url.as_str()).expect("open redis");
    let mut raw_conn = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect");
    let _: String = redis::cmd("SCRIPT")
        .arg("FLUSH")
        .query_async(&mut raw_conn)
        .await
        .expect("SCRIPT FLUSH");

    let probe = Arc::new(LiveRedisProbe::new(&config.redis).expect("probe"));
    let backend = RedisLeaseBackend::new(probe, prefix, Duration::from_secs(2));
    assert_eq!(backend.noscript_reloads(), 0);

    let rule = RuleRecord::from_spec(
        RuleSpec::simple(
            "flush-lease",
            QuotaAlgorithm::TokenBucket {
                capacity: 10,
                refill_tokens: 1,
                refill_interval_ms: 1_000,
            },
        ),
        FailureMode::FailClosed,
        0,
    );

    let acq1 = backend
        .acquire(LeaseAcquireParams {
            rule: &rule,
            subject: "s1",
            lease_id: "lse_r_flush_1",
            max_concurrency: 2,
            cost: 1,
            ttl_ms: 5_000,
            dry_run: false,
        })
        .await
        .expect("acquire 1");
    assert!(acq1.acquired);
    assert_eq!(backend.noscript_reloads(), 1);

    let rel1 = backend.release("lse_r_flush_1").await.expect("release 1");
    assert!(rel1.released);
    assert_eq!(backend.noscript_reloads(), 2);

    // Second acquire + release uses cached EVALSHA with 0 additional reloads.
    let acq2 = backend
        .acquire(LeaseAcquireParams {
            rule: &rule,
            subject: "s1",
            lease_id: "lse_r_flush_2",
            max_concurrency: 2,
            cost: 1,
            ttl_ms: 5_000,
            dry_run: false,
        })
        .await
        .expect("acquire 2");
    assert!(acq2.acquired);
    let rel2 = backend.release("lse_r_flush_2").await.expect("release 2");
    assert!(rel2.released);
    assert_eq!(backend.noscript_reloads(), 2);
}
