use std::collections::HashMap;
use std::net::TcpListener as StdTcpListener;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, HeaderName};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;
use traffic_governor::redis::BoxFuture;
use traffic_governor::{
    AppConfig, AppState, AuditEmitter, BackendEvalOutcome, CircuitBreakingQuotaBackend, Clock,
    HEADER_CORRELATION_ID, HEADER_REQUEST_ID, LiveRedisProbe, MetricsRegistry,
    PROMETHEUS_CONTENT_TYPE, QuotaBackend, QuotaBackendError, QuotaEngine, RedisCheckError,
    RedisCircuitBreaker, RedisHealthProbe, RuleRecord, UnavailableLeaseBackend, build_router,
    serve_with_shutdown,
};

struct HealthyProbe;

impl RedisHealthProbe for HealthyProbe {
    fn ping(&self) -> BoxFuture<'_, Result<Duration, RedisCheckError>> {
        Box::pin(async { Ok(Duration::from_millis(1)) })
    }
}

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct ToggleBackend(AtomicBool);

impl QuotaBackend for ToggleBackend {
    fn evaluate<'a>(
        &'a self,
        rule: &'a RuleRecord,
        _subject: &'a str,
        _cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        let limit = rule.limit();
        Box::pin(async move {
            if self.0.load(Ordering::SeqCst) {
                Err(QuotaBackendError::Timeout { timeout_ms: 200 })
            } else {
                Ok(BackendEvalOutcome {
                    allowed: true,
                    limit,
                    remaining: limit.saturating_sub(1),
                    retry_after_ms: 0,
                    reset_after_ms: 1_000,
                    now_ms: 1_700_000_000_000,
                })
            }
        })
    }
}

fn config_with(overrides: &[(&str, &str)]) -> AppConfig {
    let vars: HashMap<&str, &str> = overrides.iter().copied().collect();
    AppConfig::from_map(&vars).expect("valid config")
}

fn reserve_unused_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn live_redis_url() -> String {
    std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6381/0".to_owned())
}

fn unique_prefix(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("tg_p5_{label}_{nanos}")
}

async fn send_raw(
    app: &axum::Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    for &(k, v) in headers {
        builder = builder.header(HeaderName::from_bytes(k.as_bytes()).expect("hdr"), v);
    }
    let req = if let Some(json_body) = body {
        builder
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json_body).expect("serialize"),
            ))
            .expect("req")
    } else {
        builder.body(Body::empty()).expect("empty req")
    };

    let resp = app.clone().oneshot(req).await.expect("respond");
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    (status, hdrs, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn correlation_and_request_id_generation_and_propagation() {
    let config = config_with(&[("AUTH_API_KEYS", "corr-key")]);
    let app = build_router(AppState::new(config, Arc::new(HealthyProbe)));

    // Auto-generated request_id and correlation_id when omitted.
    let (st, hdrs, _) = send_raw(&app, Method::GET, "/healthz", &[], None).await;
    assert_eq!(st, StatusCode::OK);
    let req_id = hdrs
        .get(&HEADER_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .expect("x-request-id must be generated");
    let corr_id = hdrs
        .get(&HEADER_CORRELATION_ID)
        .and_then(|v| v.to_str().ok())
        .expect("x-correlation-id must be generated");
    assert!(req_id.starts_with("req_"));
    assert_eq!(req_id, corr_id);

    // Client-supplied request/correlation IDs are preserved even on 401 and 200 responses.
    let (st401, hdrs401, _) = send_raw(
        &app,
        Method::GET,
        "/v1/rules",
        &[
            ("x-request-id", "client-req-42"),
            ("x-correlation-id", "trace-corr-99"),
        ],
        None,
    )
    .await;
    assert_eq!(st401, StatusCode::UNAUTHORIZED);
    assert_eq!(hdrs401.get(&HEADER_REQUEST_ID).unwrap(), "client-req-42");
    assert_eq!(
        hdrs401.get(&HEADER_CORRELATION_ID).unwrap(),
        "trace-corr-99"
    );

    let (st200, hdrs200, _) = send_raw(
        &app,
        Method::GET,
        "/v1/rules",
        &[
            ("x-api-key", "corr-key"),
            ("x-request-id", "client-req-43"),
            ("x-correlation-id", "trace-corr-100"),
        ],
        None,
    )
    .await;
    assert_eq!(st200, StatusCode::OK);
    assert_eq!(hdrs200.get(&HEADER_REQUEST_ID).unwrap(), "client-req-43");
    assert_eq!(
        hdrs200.get(&HEADER_CORRELATION_ID).unwrap(),
        "trace-corr-100"
    );
}

#[tokio::test]
async fn prometheus_metrics_reports_decisions_fallback_auth_audit_circuit_and_http() {
    let config = config_with(&[
        ("AUTH_API_KEYS", "metrics-key"),
        ("QUOTA_DEFAULT_FAILURE_MODE", "fail_open"),
        ("AUDIT_RING_CAPACITY", "3"),
        ("AUDIT_CHANNEL_CAPACITY", "2"),
        ("CB_FAILURE_THRESHOLD", "2"),
        ("CB_OPEN_DURATION_MS", "5000"),
    ]);
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let metrics = MetricsRegistry::new();
    let (audit, _sink_rx) =
        AuditEmitter::with_channel_sink(&config.audit, "us-east-1", "tg-metrics", clock.clone());
    let breaker = RedisCircuitBreaker::with_clock(&config.resilience, clock.clone(), audit.clone())
        .with_metrics(metrics.clone());
    let backend: Arc<dyn QuotaBackend> = Arc::new(CircuitBreakingQuotaBackend::new(
        Arc::new(ToggleBackend(AtomicBool::new(true))),
        breaker.clone(),
    ));
    let engine = QuotaEngine::with_backends(
        &config.quota,
        backend,
        Arc::new(UnavailableLeaseBackend::new("offline")),
        clock,
    )
    .with_audit(audit.clone())
    .with_metrics(metrics.clone());

    let app = build_router(AppState::with_full_components(
        config,
        Arc::new(HealthyProbe),
        engine,
        audit,
        breaker,
        metrics,
    ));

    // Trigger 1 auth denial (401).
    let (st_unauth, _, _) = send_raw(&app, Method::GET, "/v1/rules", &[], None).await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    let auth = &[("x-api-key", "metrics-key")];
    let (sc, _, _) = send_raw(
        &app,
        Method::POST,
        "/v1/rules",
        auth,
        Some(json!({
            "id": "m-rule",
            "algorithm": { "type": "token_bucket", "capacity": 2, "refill_tokens": 1, "refill_interval_ms": 60_000 },
            "failure_mode": "fail_open"
        })),
    )
    .await;
    assert_eq!(sc, StatusCode::CREATED);

    // 3 evals: first 2 trip circuit open (allowed via memory_fallback), 3rd fast-fails circuit & hits fallback 429.
    for _ in 0..3 {
        let _ = send_raw(
            &app,
            Method::POST,
            "/v1/evaluate",
            auth,
            Some(json!({ "rule_id": "m-rule", "subject": "tenant-m" })),
        )
        .await;
    }

    // /metrics is accessible without auth by default (METRICS_REQUIRE_AUTH=false).
    let (sm, hdrs, body) = send_raw(&app, Method::GET, "/metrics", &[], None).await;
    assert_eq!(sm, StatusCode::OK);
    assert_eq!(
        hdrs.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some(PROMETHEUS_CONTENT_TYPE)
    );

    assert!(body.contains("traffic_governor_auth_denied_total 1"));
    assert!(body.contains(
        "traffic_governor_quota_decisions_total{outcome=\"allowed\",source=\"memory_fallback\",shadow=\"false\"} 2"
    ));
    assert!(body.contains(
        "traffic_governor_quota_decisions_total{outcome=\"denied\",source=\"memory_fallback\",shadow=\"false\"} 1"
    ));
    assert!(body.contains(
        "traffic_governor_fallback_activations_total{operation=\"quota\",mode=\"fail_open\"} 3"
    ));
    assert!(body.contains("traffic_governor_circuit_breaker_state{state=\"open\"} 1"));
    assert!(body.contains(
        "traffic_governor_circuit_breaker_transitions_total{from=\"closed\",to=\"open\"} 1"
    ));
    assert!(body.contains("traffic_governor_circuit_breaker_trips_total 1"));
    assert!(body.contains("traffic_governor_circuit_breaker_rejected_total 1"));
    assert!(body.contains("traffic_governor_audit_ring_evicted_total "));
    assert!(body.contains("traffic_governor_audit_sink_dropped_total "));
    assert!(body.contains("traffic_governor_http_request_duration_seconds_bucket{le=\"+Inf\"}"));
}

#[tokio::test]
async fn metrics_endpoint_honors_optional_metrics_require_auth() {
    let config = config_with(&[
        ("AUTH_API_KEYS", "secret-scrape-key"),
        ("METRICS_REQUIRE_AUTH", "true"),
    ]);
    let app = build_router(AppState::new(config, Arc::new(HealthyProbe)));

    let (st_no_auth, _, _) = send_raw(&app, Method::GET, "/metrics", &[], None).await;
    assert_eq!(st_no_auth, StatusCode::UNAUTHORIZED);

    let (st_authed, _, body) = send_raw(
        &app,
        Method::GET,
        "/metrics",
        &[("x-api-key", "secret-scrape-key")],
        None,
    )
    .await;
    assert_eq!(st_authed, StatusCode::OK);
    assert!(body.contains("traffic_governor_http_requests_total"));
}

#[cfg(unix)]
#[tokio::test]
async fn structured_json_logs_redact_secrets_and_propagate_correlation_ids() {
    let app_port = reserve_unused_port();
    let unused_redis_port = reserve_unused_port();
    let bin = env!("CARGO_BIN_EXE_traffic-governor");

    let child = Command::new(bin)
        .env("APP_HOST", "127.0.0.1")
        .env("APP_PORT", app_port.to_string())
        .env(
            "REDIS_URL",
            format!("redis://admin:redis-secret-pw@127.0.0.1:{unused_redis_port}/0"),
        )
        .env("REDIS_CONNECT_TIMEOUT_MS", "150")
        .env("REDIS_HEALTHCHECK_TIMEOUT_MS", "150")
        .env("AUTH_API_KEYS", "ultra-secret-api-key-777")
        .env("LOG_FORMAT", "json")
        .env("RUST_LOG", "info,traffic_governor=info")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn traffic-governor");

    let pid = child.id();
    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{app_port}");

    let mut ready = false;
    for _ in 0..40 {
        if client.get(format!("{base}/healthz")).send().await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "binary did not start listening in time");

    // 1. Authenticated request with X-API-Key + explicit request/correlation IDs.
    let ok_resp = client
        .get(format!("{base}/v1/rules"))
        .header("x-api-key", "ultra-secret-api-key-777")
        .header("x-request-id", "req-e2e-555")
        .header("x-correlation-id", "corr-e2e-555")
        .send()
        .await
        .expect("authed req");
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        ok_resp.headers().get("x-request-id").unwrap(),
        "req-e2e-555"
    );
    assert_eq!(
        ok_resp.headers().get("x-correlation-id").unwrap(),
        "corr-e2e-555"
    );

    // 2. Invalid Bearer token request.
    let bad_resp = client
        .get(format!("{base}/v1/rules"))
        .header("authorization", "Bearer leaked-bearer-token-888")
        .send()
        .await
        .expect("invalid bearer req");
    assert_eq!(bad_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Gracefully stop binary with SIGTERM and inspect all stdout JSON log lines.
    let kill = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("kill -TERM");
    assert!(kill.success());

    let output = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait_with_output()),
    )
    .await
    .expect("binary did not exit on SIGTERM")
    .expect("join")
    .expect("wait_with_output");
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.trim().is_empty(), "expected JSON logs on stdout");
    assert!(
        !stdout.contains("ultra-secret-api-key-777"),
        "API key leaked in logs:\n{stdout}"
    );
    assert!(
        !stdout.contains("leaked-bearer-token-888"),
        "Bearer token leaked in logs:\n{stdout}"
    );
    assert!(
        !stdout.contains("redis-secret-pw"),
        "Redis password leaked in logs:\n{stdout}"
    );
    assert!(stdout.contains("req-e2e-555"), "missing request_id in logs");
    assert!(
        stdout.contains("corr-e2e-555"),
        "missing correlation_id in logs"
    );

    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let parsed: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid JSON log line ({e}): {line}"));
        assert!(parsed.is_object());
    }
}

async fn exercise_live_quota_and_lease_ops(client: &reqwest::Client, base: &str) {
    client
        .post(format!("{base}/v1/rules"))
        .json(&json!({
            "id": "live-m-rule",
            "algorithm": { "type": "token_bucket", "capacity": 1, "refill_tokens": 1, "refill_interval_ms": 60_000 },
            "max_concurrency": 1,
            "default_lease_ttl_ms": 120
        }))
        .send()
        .await
        .expect("create");

    // 1 allowed + 1 denied + 1 shadow_would_deny
    for body in [
        json!({ "rule_id": "live-m-rule", "subject": "s1" }),
        json!({ "rule_id": "live-m-rule", "subject": "s1" }),
        json!({ "rule_id": "live-m-rule", "subject": "s1", "shadow": true }),
    ] {
        let _ = client
            .post(format!("{base}/v1/evaluate"))
            .json(&body)
            .send()
            .await
            .expect("eval");
    }

    // Acquire lease -> let expire -> acquire again (reclaims 1) -> release.
    let _ = client
        .post(format!("{base}/v1/leases/acquire"))
        .json(&json!({ "rule_id": "live-m-rule", "subject": "s1" }))
        .send()
        .await
        .expect("l1");
    tokio::time::sleep(Duration::from_millis(160)).await;
    let l2: Value = client
        .post(format!("{base}/v1/leases/acquire"))
        .json(&json!({ "rule_id": "live-m-rule", "subject": "s1", "ttl_ms": 5000 }))
        .send()
        .await
        .expect("l2")
        .json()
        .await
        .expect("l2 json");
    let id2 = l2["lease_id"].as_str().expect("id2");
    let _ = client
        .post(format!("{base}/v1/leases/{id2}/release"))
        .send()
        .await
        .expect("rel2");
}

fn assert_live_metrics_output(metrics_text: &str) {
    for expected in [
        "traffic_governor_quota_decisions_total{outcome=\"allowed\",source=\"redis\",shadow=\"false\"} 1",
        "traffic_governor_quota_decisions_total{outcome=\"denied\",source=\"redis\",shadow=\"false\"} 1",
        "traffic_governor_quota_decisions_total{outcome=\"shadow_would_deny\",source=\"redis\",shadow=\"true\"} 1",
        "traffic_governor_redis_lua_evalsha_total{script=\"token_bucket\"} 3",
        "traffic_governor_redis_lua_noscript_reloads_total{script=\"token_bucket\"} 1",
        "traffic_governor_redis_lua_evalsha_total{script=\"lease_acquire\"} 2",
        "traffic_governor_redis_lua_noscript_reloads_total{script=\"lease_acquire\"} 1",
        "traffic_governor_lease_acquires_total{outcome=\"acquired\",source=\"redis\"} 2",
        "traffic_governor_lease_reclaimed_expired_total{source=\"redis\"} 1",
        "traffic_governor_lease_releases_total{outcome=\"released\",source=\"redis\"} 1",
    ] {
        assert!(
            metrics_text.contains(expected),
            "missing metric line `{expected}` in:\n{metrics_text}"
        );
    }
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn live_redis_metrics_track_lua_evalsha_noscript_and_lease_reclaim() {
    let prefix = unique_prefix("live_metrics");
    let redis_url = live_redis_url();

    // Flush Redis scripts so EVALSHA triggers genuine NOSCRIPT reloads tracked in /metrics.
    let raw_client = redis::Client::open(redis_url.as_str()).expect("redis client");
    let mut raw_conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("redis conn");
    let _: String = redis::cmd("SCRIPT")
        .arg("FLUSH")
        .query_async(&mut raw_conn)
        .await
        .expect("SCRIPT FLUSH");

    let config = config_with(&[
        ("REDIS_URL", redis_url.as_str()),
        ("REDIS_KEY_PREFIX", prefix.as_str()),
        ("REDIS_EVAL_TIMEOUT_MS", "2000"),
    ]);
    let probe = Arc::new(LiveRedisProbe::new(&config.redis).expect("probe"));
    probe.warm_up().await;
    let app = build_router(AppState::from_live_redis(config, probe));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = oneshot::channel::<()>();
    let server = tokio::spawn(serve_with_shutdown(
        listener,
        app,
        async move {
            let _ = rx.await;
        },
        Duration::from_secs(5),
    ));

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");
    exercise_live_quota_and_lease_ops(&client, &base).await;

    let metrics_text = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .expect("scrape metrics")
        .text()
        .await
        .expect("metrics text");
    assert_live_metrics_output(&metrics_text);

    let _ = tx.send(());
    server.await.expect("join").expect("shutdown");
}
