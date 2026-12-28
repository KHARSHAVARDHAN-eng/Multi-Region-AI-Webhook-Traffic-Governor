use std::collections::HashMap;
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};
use tower::ServiceExt;
use traffic_governor::redis::BoxFuture;
use traffic_governor::{
    AppConfig, AppState, AuditEmitter, AuditEventKind, AuditEventsResponse, BackendEvalOutcome,
    CircuitBreakingQuotaBackend, CircuitState, Clock, LiveRedisProbe, QuotaBackend,
    QuotaBackendError, QuotaEngine, RedisCheckError, RedisCircuitBreaker, RedisHealthProbe,
    ResilienceStatusResponse, RuleRecord, UnavailableLeaseBackend, build_router,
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
    fn new(start_ms: u64) -> Self {
        Self(AtomicU64::new(start_ms))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct FaultInjectableBackend {
    failing: AtomicBool,
    calls: AtomicU64,
}

impl FaultInjectableBackend {
    fn new(initially_failing: bool) -> Self {
        Self {
            failing: AtomicBool::new(initially_failing),
            calls: AtomicU64::new(0),
        }
    }

    fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl QuotaBackend for FaultInjectableBackend {
    fn evaluate<'a>(
        &'a self,
        rule: &'a RuleRecord,
        _subject: &'a str,
        cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        let limit = rule.limit();
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.failing.load(Ordering::SeqCst) {
                Err(QuotaBackendError::Timeout { timeout_ms: 250 })
            } else {
                Ok(BackendEvalOutcome {
                    allowed: true,
                    limit,
                    remaining: limit.saturating_sub(cost),
                    retry_after_ms: 0,
                    reset_after_ms: 1_000,
                    now_ms: 1_700_000_000_000,
                })
            }
        })
    }
}

struct BlockingBackend {
    entered: Arc<AtomicUsize>,
    entered_notify: Arc<Notify>,
    release: Arc<Notify>,
}

impl QuotaBackend for BlockingBackend {
    fn evaluate<'a>(
        &'a self,
        rule: &'a RuleRecord,
        _subject: &'a str,
        _cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        let limit = rule.limit();
        let entered = Arc::clone(&self.entered);
        let entered_notify = Arc::clone(&self.entered_notify);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            entered.fetch_add(1, Ordering::SeqCst);
            entered_notify.notify_waiters();
            release.notified().await;
            Ok(BackendEvalOutcome {
                allowed: true,
                limit,
                remaining: limit.saturating_sub(1),
                retry_after_ms: 0,
                reset_after_ms: 1_000,
                now_ms: 1_700_000_000_000,
            })
        })
    }
}

fn config_with(overrides: &[(&str, &str)]) -> AppConfig {
    let vars: HashMap<&str, &str> = overrides.iter().copied().collect();
    AppConfig::from_map(&vars).expect("valid config")
}

async fn send_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for &(k, v) in headers {
        builder = builder.header(k, v);
    }
    let req = if let Some(json_body) = body {
        builder
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json_body).expect("serialize"),
            ))
            .expect("build req")
    } else {
        builder.body(Body::empty()).expect("build empty req")
    };

    let resp = app.clone().oneshot(req).await.expect("router respond");
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let parsed: Value = serde_json::from_slice(&bytes).expect("valid JSON");
    (status, hdrs, parsed)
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
    format!("tg_p4_{label}_{nanos}")
}

async fn spawn_server(
    app: axum::Router,
) -> (
    String,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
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
    (format!("http://{addr}"), tx, server)
}

#[tokio::test]
async fn auth_disabled_by_default_allows_v1_without_key() {
    let config = config_with(&[]);
    let app = build_router(AppState::new(config, Arc::new(HealthyProbe)));

    let (s1, _, _) = send_req(&app, Method::GET, "/healthz", &[], None).await;
    assert_eq!(s1, StatusCode::OK);

    let (s2, _, _) = send_req(&app, Method::GET, "/v1/rules", &[], None).await;
    assert_eq!(s2, StatusCode::OK);

    let (s3, _, _) = send_req(&app, Method::GET, "/v1/audit/events", &[], None).await;
    assert_eq!(s3, StatusCode::OK);

    let (s4, _, _) = send_req(&app, Method::GET, "/v1/resilience/status", &[], None).await;
    assert_eq!(s4, StatusCode::OK);
}

#[tokio::test]
async fn auth_enabled_enforces_401_accepts_rotated_keys_and_exempts_healthz() {
    let config = config_with(&[("AUTH_API_KEYS", "primary-key-001, secondary-key-002")]);
    let app = build_router(AppState::new(config, Arc::new(HealthyProbe)));

    // /healthz must remain accessible without any API key.
    let (sh, _, _) = send_req(&app, Method::GET, "/healthz", &[], None).await;
    assert_eq!(sh, StatusCode::OK);

    // Missing key -> 401 with WWW-Authenticate
    let (s1, h1, b1) = send_req(&app, Method::GET, "/v1/rules", &[], None).await;
    assert_eq!(s1, StatusCode::UNAUTHORIZED);
    assert!(h1.contains_key(WWW_AUTHENTICATE));
    assert_eq!(b1["error"], "unauthorized");

    // Wrong X-API-Key -> 401
    let (s2, _, _) = send_req(
        &app,
        Method::GET,
        "/v1/rules",
        &[("x-api-key", "wrong-key")],
        None,
    )
    .await;
    assert_eq!(s2, StatusCode::UNAUTHORIZED);

    // Wrong Bearer token -> 401
    let (s3, _, _) = send_req(
        &app,
        Method::GET,
        "/v1/resilience/status",
        &[(AUTHORIZATION.as_str(), "Bearer wrong-token")],
        None,
    )
    .await;
    assert_eq!(s3, StatusCode::UNAUTHORIZED);

    // Valid X-API-Key (primary) -> 200
    let (s4, _, _) = send_req(
        &app,
        Method::GET,
        "/v1/rules",
        &[("x-api-key", "primary-key-001")],
        None,
    )
    .await;
    assert_eq!(s4, StatusCode::OK);

    // Valid Authorization: Bearer (secondary key) -> 200
    let (s5, _, b5) = send_req(
        &app,
        Method::GET,
        "/v1/audit/events",
        &[(AUTHORIZATION.as_str(), "Bearer secondary-key-002")],
        None,
    )
    .await;
    assert_eq!(s5, StatusCode::OK);
    let audit: AuditEventsResponse = serde_json::from_value(b5).expect("parse audit");
    let auth_denials = audit
        .events
        .iter()
        .filter(|e| e.kind == AuditEventKind::AuthDenied)
        .count();
    assert_eq!(auth_denials, 3);
}

#[tokio::test]
async fn circuit_breaker_trips_fast_fails_half_open_probes_and_closes_with_audit() {
    let config = config_with(&[
        ("QUOTA_DEFAULT_FAILURE_MODE", "fail_closed"),
        ("CB_FAILURE_THRESHOLD", "2"),
        ("CB_OPEN_DURATION_MS", "1000"),
        ("CB_HALF_OPEN_MAX_PROBES", "1"),
        ("CB_HALF_OPEN_SUCCESS_THRESHOLD", "2"),
    ]);
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let audit = AuditEmitter::in_memory(&config.audit, "us-east-1", "tg-cb-test");
    let breaker = RedisCircuitBreaker::with_clock(&config.resilience, clock.clone(), audit.clone());
    let fault_backend = Arc::new(FaultInjectableBackend::new(true));
    let guarded: Arc<dyn QuotaBackend> = Arc::new(CircuitBreakingQuotaBackend::new(
        fault_backend.clone(),
        breaker.clone(),
    ));
    let engine = QuotaEngine::with_backends(
        &config.quota,
        guarded,
        Arc::new(UnavailableLeaseBackend::new("unused")),
        clock.clone(),
    )
    .with_audit(audit.clone());

    let app = build_router(AppState::with_components(
        config,
        Arc::new(HealthyProbe),
        engine,
        audit,
        breaker,
    ));

    let (sc, _, _) = send_req(
        &app,
        Method::POST,
        "/v1/rules",
        &[],
        Some(json!({
            "id": "cb-rule",
            "algorithm": { "type": "token_bucket", "capacity": 10, "refill_tokens": 1, "refill_interval_ms": 1000 },
            "failure_mode": "fail_closed"
        })),
    )
    .await;
    assert_eq!(sc, StatusCode::CREATED);

    let eval_once = || {
        let app = app.clone();
        async move {
            send_req(
                &app,
                Method::POST,
                "/v1/evaluate",
                &[],
                Some(json!({ "rule_id": "cb-rule", "subject": "t1" })),
            )
            .await
        }
    };

    for _ in 0..2 {
        assert_eq!(eval_once().await.0, StatusCode::SERVICE_UNAVAILABLE);
    }
    assert_eq!(fault_backend.calls(), 2);

    for _ in 0..2 {
        let (st, hdrs, _) = eval_once().await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert!(hdrs.contains_key(RETRY_AFTER));
    }
    assert_eq!(
        fault_backend.calls(),
        2,
        "open circuit must fast-fail without calling backend"
    );

    clock.advance(1_000);
    fault_backend.set_failing(false);

    for _ in 0..2 {
        assert_eq!(eval_once().await.0, StatusCode::OK);
    }
    assert_eq!(fault_backend.calls(), 4);

    let (ss, _, bs) = send_req(&app, Method::GET, "/v1/resilience/status", &[], None).await;
    assert_eq!(ss, StatusCode::OK);
    let status: ResilienceStatusResponse = serde_json::from_value(bs).expect("parse status");
    assert_eq!(status.circuit_breaker.state, CircuitState::Closed);
    assert_eq!(status.circuit_breaker.trips_total, 1);
    assert_eq!(status.circuit_breaker.rejected_total, 2);

    let (_, _, ba) = send_req(&app, Method::GET, "/v1/audit/events", &[], None).await;
    let events: AuditEventsResponse = serde_json::from_value(ba).expect("parse audit");
    let kinds: Vec<AuditEventKind> = events.events.iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&AuditEventKind::DegradedModeEntered));
    assert!(kinds.contains(&AuditEventKind::DegradedModeRecovered));
    assert_eq!(
        kinds
            .iter()
            .filter(|&&k| k == AuditEventKind::CircuitStateChanged)
            .count(),
        3
    );
}

async fn spawn_bp_eval(
    client: reqwest::Client,
    base: String,
    rule_id: &'static str,
    subject: &'static str,
) -> (reqwest::StatusCode, bool, Option<String>) {
    let resp = client
        .post(format!("{base}/v1/evaluate"))
        .json(&json!({ "rule_id": rule_id, "subject": subject }))
        .send()
        .await
        .expect("bp eval req");
    let bp_hdr = resp
        .headers()
        .get("x-traffic-governor-backpressure")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    (
        resp.status(),
        resp.headers().contains_key("retry-after"),
        bp_hdr,
    )
}

async fn create_bp_rule(client: &reqwest::Client, base: &str, rule_id: &str) {
    let create = client
        .post(format!("{base}/v1/rules"))
        .json(&json!({
            "id": rule_id,
            "algorithm": { "type": "token_bucket", "capacity": 100, "refill_tokens": 10, "refill_interval_ms": 1000 }
        }))
        .send()
        .await
        .expect("create rule");
    assert_eq!(create.status(), reqwest::StatusCode::CREATED);
}

#[tokio::test]
async fn backpressure_sheds_excess_load_with_503_and_retry_after_while_exempting_healthz() {
    let config = config_with(&[
        ("BP_MAX_IN_FLIGHT", "2"),
        ("BP_MAX_QUEUE_DEPTH", "1"),
        ("BP_QUEUE_TIMEOUT_MS", "500"),
        ("BP_SHED_STATUS", "503"),
    ]);
    let entered = Arc::new(AtomicUsize::new(0));
    let entered_notify = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let backend = Arc::new(BlockingBackend {
        entered: Arc::clone(&entered),
        entered_notify: Arc::clone(&entered_notify),
        release: Arc::clone(&release),
    });
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        backend,
    ));

    let (base, tx, server) = spawn_server(app).await;
    let client = reqwest::Client::new();
    create_bp_rule(&client, &base, "bp-rule").await;

    let in_flight_tasks: Vec<_> = (0..2)
        .map(|_| {
            tokio::spawn(spawn_bp_eval(
                client.clone(),
                base.clone(),
                "bp-rule",
                "busy",
            ))
        })
        .collect();
    while entered.load(Ordering::SeqCst) < 2 {
        entered_notify.notified().await;
    }

    let overflow_tasks: Vec<_> = (0..4)
        .map(|_| {
            tokio::spawn(spawn_bp_eval(
                client.clone(),
                base.clone(),
                "bp-rule",
                "overflow",
            ))
        })
        .collect();

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .expect("healthz")
            .status(),
        reqwest::StatusCode::OK
    );

    release.notify_waiters();
    tokio::time::sleep(Duration::from_millis(40)).await;
    release.notify_waiters();

    for t in in_flight_tasks {
        assert_eq!(t.await.expect("join in_flight").0, reqwest::StatusCode::OK);
    }

    let (mut queued_ok, mut shed_503) = (0_usize, 0_usize);
    for t in overflow_tasks {
        let (st, has_retry_after, bp_hdr) = t.await.expect("join overflow");
        match st {
            reqwest::StatusCode::OK => queued_ok += 1,
            reqwest::StatusCode::SERVICE_UNAVAILABLE => {
                assert!(has_retry_after && bp_hdr.as_deref() == Some("queue_full"));
                shed_503 += 1;
            }
            other => panic!("unexpected status: {other}"),
        }
    }
    assert_eq!((queued_ok, shed_503), (1, 3));

    let status: ResilienceStatusResponse = client
        .get(format!("{base}/v1/resilience/status"))
        .send()
        .await
        .expect("resilience status")
        .json()
        .await
        .expect("parse status");
    assert_eq!(
        (
            status.backpressure.in_flight,
            status.backpressure.queued,
            status.backpressure.shed_total
        ),
        (1, 0, 3)
    );

    let _ = tx.send(());
    server.await.expect("join").expect("shutdown");
}

#[tokio::test]
async fn backpressure_queue_timeout_sheds_with_configured_429() {
    let config = config_with(&[
        ("BP_MAX_IN_FLIGHT", "1"),
        ("BP_MAX_QUEUE_DEPTH", "2"),
        ("BP_QUEUE_TIMEOUT_MS", "60"),
        ("BP_SHED_STATUS", "429"),
    ]);
    let entered = Arc::new(AtomicUsize::new(0));
    let entered_notify = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let backend = Arc::new(BlockingBackend {
        entered: Arc::clone(&entered),
        entered_notify: Arc::clone(&entered_notify),
        release: Arc::clone(&release),
    });
    let app = build_router(AppState::with_quota_backend(
        config,
        Arc::new(HealthyProbe),
        backend,
    ));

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

    client
        .post(format!("{base}/v1/rules"))
        .json(&json!({
            "id": "bp-timeout-rule",
            "algorithm": { "type": "token_bucket", "capacity": 100, "refill_tokens": 10, "refill_interval_ms": 1000 }
        }))
        .send()
        .await
        .expect("create rule");

    let c1 = client.clone();
    let url1 = format!("{base}/v1/evaluate");
    let first = tokio::spawn(async move {
        c1.post(url1)
            .json(&json!({ "rule_id": "bp-timeout-rule", "subject": "s1" }))
            .send()
            .await
            .expect("first")
            .status()
    });
    while entered.load(Ordering::SeqCst) < 1 {
        entered_notify.notified().await;
    }

    // Second request enters queue and times out after 60ms -> 429 + queue_timeout + Retry-After.
    let second = client
        .post(format!("{base}/v1/evaluate"))
        .json(&json!({ "rule_id": "bp-timeout-rule", "subject": "s2" }))
        .send()
        .await
        .expect("queued timeout req");
    assert_eq!(second.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert!(second.headers().contains_key("retry-after"));
    assert_eq!(
        second
            .headers()
            .get("x-traffic-governor-backpressure")
            .unwrap(),
        "queue_timeout"
    );

    release.notify_waiters();
    assert_eq!(first.await.expect("join first"), reqwest::StatusCode::OK);

    let _ = tx.send(());
    server.await.expect("join").expect("shutdown");
}

#[tokio::test]
async fn audit_ring_overflow_and_nonblocking_sink_backpressure_accounting() {
    let config = config_with(&[
        ("QUOTA_DEFAULT_FAILURE_MODE", "fail_open"),
        ("AUDIT_RING_CAPACITY", "4"),
        ("AUDIT_CHANNEL_CAPACITY", "2"),
    ]);
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let (audit, mut sink_rx) =
        AuditEmitter::with_channel_sink(&config.audit, "us-east-1", "tg-audit", clock.clone());
    let breaker = RedisCircuitBreaker::with_clock(&config.resilience, clock.clone(), audit.clone());
    let engine = QuotaEngine::with_backends(
        &config.quota,
        Arc::new(FaultInjectableBackend::new(true)),
        Arc::new(UnavailableLeaseBackend::new("offline")),
        clock,
    )
    .with_audit(audit.clone());

    let app = build_router(AppState::with_components(
        config,
        Arc::new(HealthyProbe),
        engine,
        audit.clone(),
        breaker,
    ));

    // Trigger rule_created, rule_conflict, degraded_mode_entered, quota_denied x3, lease_acquired, lease_denied.
    let rule = json!({
        "id": "audit-rule",
        "algorithm": { "type": "token_bucket", "capacity": 1, "refill_tokens": 1, "refill_interval_ms": 60_000 },
        "max_concurrency": 1,
        "failure_mode": "fail_open"
    });
    assert_eq!(
        send_req(&app, Method::POST, "/v1/rules", &[], Some(rule))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        send_req(
            &app,
            Method::POST,
            "/v1/rules",
            &[],
            Some(json!({
                "id": "audit-rule",
                "algorithm": { "type": "token_bucket", "capacity": 9, "refill_tokens": 1, "refill_interval_ms": 60_000 },
                "failure_mode": "fail_open"
            })),
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    for _ in 0..4 {
        let _ = send_req(
            &app,
            Method::POST,
            "/v1/evaluate",
            &[],
            Some(json!({ "rule_id": "audit-rule", "subject": "t1" })),
        )
        .await;
    }

    let (_, _, body) = send_req(&app, Method::GET, "/v1/audit/events?limit=10", &[], None).await;
    let resp: AuditEventsResponse = serde_json::from_value(body).expect("parse audit");
    assert!(resp.stats.emitted_total >= 6);
    assert_eq!(resp.stats.ring_len, 4);
    assert_eq!(resp.events.len(), 4);
    assert_eq!(resp.stats.ring_evicted_total, resp.stats.emitted_total - 4);
    assert_eq!(resp.stats.sink_dropped_total, resp.stats.emitted_total - 2);

    // Channel holds exactly 2 buffered events without ever blocking emitters.
    assert!(sink_rx.try_recv().is_ok());
    assert!(sink_rx.try_recv().is_ok());
    assert!(sink_rx.try_recv().is_err());
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn live_redis_audit_stream_xadd_persists_events_with_maxlen() {
    let prefix = unique_prefix("audit_stream");
    let redis_url = live_redis_url();
    let config = config_with(&[
        ("REDIS_URL", redis_url.as_str()),
        ("REDIS_KEY_PREFIX", prefix.as_str()),
        ("REDIS_EVAL_TIMEOUT_MS", "2000"),
        ("AUDIT_REDIS_STREAM_ENABLED", "true"),
        ("AUDIT_REDIS_STREAM_MAXLEN", "50"),
    ]);

    let probe = Arc::new(LiveRedisProbe::new(&config.redis).expect("probe"));
    probe.warm_up().await;
    let (base, tx, server) =
        spawn_server(build_router(AppState::from_live_redis(config, probe))).await;
    let client = reqwest::Client::new();

    client
        .post(format!("{base}/v1/rules"))
        .json(&json!({
            "id": "stream-rule",
            "algorithm": { "type": "token_bucket", "capacity": 1, "refill_tokens": 1, "refill_interval_ms": 60_000 },
            "max_concurrency": 1
        }))
        .send()
        .await
        .expect("create rule");

    let e1 = client
        .post(format!("{base}/v1/evaluate"))
        .json(&json!({ "rule_id": "stream-rule", "subject": "s1" }))
        .send()
        .await
        .expect("e1")
        .status();
    let e2 = client
        .post(format!("{base}/v1/evaluate"))
        .json(&json!({ "rule_id": "stream-rule", "subject": "s1" }))
        .send()
        .await
        .expect("e2")
        .status();
    assert_eq!(
        (e1, e2),
        (
            reqwest::StatusCode::OK,
            reqwest::StatusCode::TOO_MANY_REQUESTS
        )
    );

    let acq: Value = client
        .post(format!("{base}/v1/leases/acquire"))
        .json(&json!({ "rule_id": "stream-rule", "subject": "s1" }))
        .send()
        .await
        .expect("acquire")
        .json()
        .await
        .expect("acq json");
    let lease_id = acq["lease_id"].as_str().expect("lease_id");
    assert_eq!(
        client
            .post(format!("{base}/v1/leases/{lease_id}/release"))
            .send()
            .await
            .expect("release")
            .status(),
        reqwest::StatusCode::OK
    );

    let mut written = 0_u64;
    for _ in 0..30 {
        let res: ResilienceStatusResponse = client
            .get(format!("{base}/v1/resilience/status"))
            .send()
            .await
            .expect("status")
            .json()
            .await
            .expect("status json");
        written = res.audit.sink_written_total;
        if written >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        written >= 4,
        "expected >= 4 Redis stream writes, got {written}"
    );

    let raw_client = redis::Client::open(redis_url.as_str()).expect("open redis");
    let mut conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("connect");
    let stream_len: u64 = redis::cmd("XLEN")
        .arg(format!("{prefix}:audit:events"))
        .query_async(&mut conn)
        .await
        .expect("XLEN");
    assert!(
        stream_len >= 4,
        "expected >= 4 stream entries, got {stream_len}"
    );

    let _ = tx.send(());
    server.await.expect("join").expect("shutdown");
}

#[tokio::test]
async fn live_tcp_circuit_breaker_trips_against_unreachable_redis_and_falls_back_fail_open() {
    let unused_port = reserve_unused_port();
    let bad_redis = format!("redis://127.0.0.1:{unused_port}/0");
    let config = config_with(&[
        ("REDIS_URL", bad_redis.as_str()),
        ("REDIS_CONNECT_TIMEOUT_MS", "150"),
        ("REDIS_EVAL_TIMEOUT_MS", "150"),
        ("QUOTA_DEFAULT_FAILURE_MODE", "fail_open"),
        ("CB_FAILURE_THRESHOLD", "2"),
        ("CB_OPEN_DURATION_MS", "10000"),
    ]);

    let probe = Arc::new(LiveRedisProbe::new(&config.redis).expect("probe"));
    let app = build_router(AppState::from_live_redis(config, probe));

    let (sc, _, _) = send_req(
        &app,
        Method::POST,
        "/v1/rules",
        &[],
        Some(json!({
            "id": "cb-live-open",
            "algorithm": { "type": "token_bucket", "capacity": 5, "refill_tokens": 1, "refill_interval_ms": 60_000 },
            "failure_mode": "fail_open"
        })),
    )
    .await;
    assert_eq!(sc, StatusCode::CREATED);

    // 2 calls fail against closed port -> circuit opens; 3rd call fast-fails circuit, all 3 served via fail_open fallback!
    for _ in 0..3 {
        let (st, _, body) = send_req(
            &app,
            Method::POST,
            "/v1/evaluate",
            &[],
            Some(json!({ "rule_id": "cb-live-open", "subject": "t1" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["source"], "memory_fallback");
        assert_eq!(body["degraded"], true);
    }

    let (_, _, bs) = send_req(&app, Method::GET, "/v1/resilience/status", &[], None).await;
    let status: ResilienceStatusResponse = serde_json::from_value(bs).expect("parse status");
    assert_eq!(status.circuit_breaker.state, CircuitState::Open);
    assert!(status.circuit_breaker.trips_total >= 1);
    assert!(status.circuit_breaker.rejected_total >= 1);
}
