use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, oneshot};
use traffic_governor::{
    AppConfig, AppState, DecisionSource, EvaluateDecision, FailureMode, LiveRedisProbe,
    QuotaAlgorithm, QuotaBackend, RedisQuotaBackend, RuleRecord, RuleSpec, build_router,
    serve_with_shutdown,
};

/// Coordinates tests that call `SCRIPT FLUSH` (write lock) against concurrent Redis Lua tests
/// (read lock) so parallel test runs do not race on Redis's global script cache.
static SCRIPT_CACHE_LOCK: LazyLock<RwLock<()>> = LazyLock::new(|| RwLock::new(()));

fn live_redis_url() -> String {
    std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6381/0".to_owned())
}

fn unique_prefix(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("tg_test_{label}_{nanos}")
}

fn live_config(prefix: &str) -> AppConfig {
    let redis_url = live_redis_url();
    let vars = HashMap::from([
        ("REDIS_URL", redis_url.as_str()),
        ("REDIS_KEY_PREFIX", prefix),
        ("REDIS_EVAL_TIMEOUT_MS", "2000"),
    ]);
    AppConfig::from_map(&vars).expect("valid live redis config")
}

async fn spawn_live_server(
    prefix: &str,
) -> (
    String,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let config = live_config(prefix);
    let probe = Arc::new(LiveRedisProbe::new(&config.redis).expect("valid redis URL"));
    probe.warm_up().await;

    let app = build_router(AppState::from_live_redis(config, probe));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind live test server");
    let addr = listener.local_addr().expect("read local addr");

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
#[ignore = "requires live Redis; run with `make test-live`"]
async fn redis_lua_evalsha_reloads_after_script_flush() {
    let _flush_guard = SCRIPT_CACHE_LOCK.write().await;
    let prefix = unique_prefix("noscript");
    let config = live_config(&prefix);

    // Flush Redis script cache to force genuine NOSCRIPT on first EVALSHA.
    let client = redis::Client::open(config.redis.url.as_str()).expect("open redis client");
    let mut raw_conn = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect to live redis");
    let _: String = redis::cmd("SCRIPT")
        .arg("FLUSH")
        .query_async(&mut raw_conn)
        .await
        .expect("SCRIPT FLUSH should succeed");

    let probe = Arc::new(LiveRedisProbe::new(&config.redis).expect("probe"));
    let backend = RedisQuotaBackend::new(probe, prefix, Duration::from_secs(2));
    assert_eq!(backend.noscript_reloads(), 0);

    let tb_rule = RuleRecord::from_spec(
        RuleSpec {
            id: "evalsha-tb".to_owned(),
            algorithm: QuotaAlgorithm::TokenBucket {
                capacity: 5,
                refill_tokens: 1,
                refill_interval_ms: 1_000,
            },
            failure_mode: Some(FailureMode::FailClosed),
            description: None,
        },
        FailureMode::FailClosed,
        0,
    );
    let sw_rule = RuleRecord::from_spec(
        RuleSpec {
            id: "evalsha-sw".to_owned(),
            algorithm: QuotaAlgorithm::SlidingWindow {
                limit: 5,
                window_ms: 1_000,
            },
            failure_mode: Some(FailureMode::FailClosed),
            description: None,
        },
        FailureMode::FailClosed,
        0,
    );

    // First call per script must trigger NOSCRIPT -> SCRIPT LOAD -> EVALSHA retry.
    let tb1 = backend
        .evaluate(&tb_rule, "tenant-evalsha", 1)
        .await
        .expect("token bucket evalsha fallback should succeed");
    assert!(tb1.allowed);
    assert_eq!(tb1.remaining, 4);
    assert_eq!(backend.noscript_reloads(), 1);

    let sw1 = backend
        .evaluate(&sw_rule, "tenant-evalsha", 2)
        .await
        .expect("sliding window evalsha fallback should succeed");
    assert!(sw1.allowed);
    assert_eq!(sw1.remaining, 3);
    assert_eq!(backend.noscript_reloads(), 2);

    // Subsequent calls hit cached EVALSHA directly with zero additional reloads.
    let tb2 = backend
        .evaluate(&tb_rule, "tenant-evalsha", 1)
        .await
        .expect("cached token bucket evalsha should succeed");
    assert!(tb2.allowed);
    assert_eq!(tb2.remaining, 3);

    let sw2 = backend
        .evaluate(&sw_rule, "tenant-evalsha", 1)
        .await
        .expect("cached sliding window evalsha should succeed");
    assert!(sw2.allowed);
    assert_eq!(sw2.remaining, 2);
    assert_eq!(backend.noscript_reloads(), 2);
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn redis_lua_token_bucket_refill_headers_and_429() {
    let _guard = SCRIPT_CACHE_LOCK.read().await;
    let prefix = unique_prefix("tb_http");
    let (base_url, shutdown_tx, server) = spawn_live_server(&prefix).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base_url}/v1/rules"))
        .json(&json!({
            "id": "ai-chat-tb",
            "algorithm": {
                "type": "token_bucket",
                "capacity": 3,
                "refill_tokens": 1,
                "refill_interval_ms": 200
            },
            "failure_mode": "fail_closed"
        }))
        .send()
        .await
        .expect("create rule");
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    for expected_remaining in [2_u64, 1, 0] {
        let r = client
            .post(format!("{base_url}/v1/evaluate"))
            .json(&json!({
                "rule_id": "ai-chat-tb",
                "subject": "org:alpha",
                "cost": 1
            }))
            .send()
            .await
            .expect("evaluate");
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        assert_eq!(r.headers().get("x-ratelimit-limit").unwrap(), "3");
        assert_eq!(
            r.headers().get("x-ratelimit-remaining").unwrap(),
            &expected_remaining.to_string()
        );
        assert_eq!(
            r.headers().get("x-traffic-governor-source").unwrap(),
            "redis"
        );
        assert_eq!(
            r.headers().get("x-traffic-governor-degraded").unwrap(),
            "false"
        );
        let dec: EvaluateDecision = r.json().await.expect("parse json");
        assert!(dec.allowed);
        assert!(!dec.degraded);
        assert_eq!(dec.source, DecisionSource::Redis);
    }

    // 4th immediate request -> 429 Too Many Requests with Retry-After
    let r4 = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({
            "rule_id": "ai-chat-tb",
            "subject": "org:alpha",
            "cost": 1
        }))
        .send()
        .await
        .expect("evaluate 4th");
    assert_eq!(r4.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r4.headers().get("retry-after").unwrap(), "1");
    assert_eq!(r4.headers().get("x-ratelimit-remaining").unwrap(), "0");
    let dec4: EvaluateDecision = r4.json().await.expect("parse 429");
    assert!(!dec4.allowed);
    assert!(dec4.retry_after_ms > 0 && dec4.retry_after_ms <= 200);

    // Wait for 1 token refill (200ms + margin) -> succeeds!
    tokio::time::sleep(Duration::from_millis(260)).await;
    let r5 = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({
            "rule_id": "ai-chat-tb",
            "subject": "org:alpha",
            "cost": 1
        }))
        .send()
        .await
        .expect("evaluate after refill");
    assert_eq!(r5.status(), reqwest::StatusCode::OK);

    let _ = shutdown_tx.send(());
    server.await.expect("join").expect("clean shutdown");
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn redis_lua_sliding_window_weighted_cost_and_expiry() {
    let _guard = SCRIPT_CACHE_LOCK.read().await;
    let prefix = unique_prefix("sw_http");
    let (base_url, shutdown_tx, server) = spawn_live_server(&prefix).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base_url}/v1/rules"))
        .json(&json!({
            "id": "webhook-sw",
            "algorithm": {
                "type": "sliding_window",
                "limit": 5,
                "window_ms": 250
            }
        }))
        .send()
        .await
        .expect("create sw rule");
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    let r1 = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({ "rule_id": "webhook-sw", "subject": "hook:1", "cost": 3 }))
        .send()
        .await
        .expect("eval 1");
    assert_eq!(r1.status(), reqwest::StatusCode::OK);
    let d1: EvaluateDecision = r1.json().await.expect("d1");
    assert_eq!(d1.remaining, 2);

    let r2 = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({ "rule_id": "webhook-sw", "subject": "hook:1", "cost": 2 }))
        .send()
        .await
        .expect("eval 2");
    assert_eq!(r2.status(), reqwest::StatusCode::OK);
    let d2: EvaluateDecision = r2.json().await.expect("d2");
    assert_eq!(d2.remaining, 0);

    let r3 = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({ "rule_id": "webhook-sw", "subject": "hook:1", "cost": 1 }))
        .send()
        .await
        .expect("eval 3");
    assert_eq!(r3.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert!(r3.headers().contains_key("retry-after"));
    let d3: EvaluateDecision = r3.json().await.expect("d3");
    assert!(!d3.allowed);
    assert!(d3.retry_after_ms > 0 && d3.retry_after_ms <= 250);

    tokio::time::sleep(Duration::from_millis(290)).await;

    let r4 = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({ "rule_id": "webhook-sw", "subject": "hook:1", "cost": 4 }))
        .send()
        .await
        .expect("eval 4 after window expiry");
    assert_eq!(r4.status(), reqwest::StatusCode::OK);
    let d4: EvaluateDecision = r4.json().await.expect("d4");
    assert_eq!(d4.remaining, 1);

    let _ = shutdown_tx.send(());
    server.await.expect("join").expect("clean shutdown");
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn redis_lua_token_bucket_concurrency_burst_zero_overspend() {
    let _guard = SCRIPT_CACHE_LOCK.read().await;
    let prefix = unique_prefix("tb_burst");
    let (base_url, shutdown_tx, server) = spawn_live_server(&prefix).await;
    let client = reqwest::Client::new();

    let create = client
        .post(format!("{base_url}/v1/rules"))
        .json(&json!({
            "id": "burst-tb",
            "algorithm": {
                "type": "token_bucket",
                "capacity": 25,
                "refill_tokens": 1,
                "refill_interval_ms": 60_000
            }
        }))
        .send()
        .await
        .expect("create rule");
    assert_eq!(create.status(), reqwest::StatusCode::CREATED);

    let mut handles = Vec::with_capacity(100);
    for _ in 0..100 {
        let c = client.clone();
        let url = format!("{base_url}/v1/evaluate");
        handles.push(tokio::spawn(async move {
            let resp = c
                .post(url)
                .json(&json!({
                    "rule_id": "burst-tb",
                    "subject": "hot-tenant",
                    "cost": 1
                }))
                .send()
                .await
                .expect("burst eval");
            let status = resp.status();
            let has_retry_after = resp.headers().contains_key("retry-after");
            let source = resp
                .headers()
                .get("x-traffic-governor-source")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            (status, has_retry_after, source)
        }));
    }

    let mut allowed = 0_usize;
    let mut denied = 0_usize;
    for h in handles {
        let (status, has_retry_after, source) = h.await.expect("join");
        assert_eq!(source, "redis");
        match status {
            reqwest::StatusCode::OK => allowed += 1,
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                assert!(has_retry_after);
                denied += 1;
            }
            other => panic!("unexpected status: {other}"),
        }
    }

    assert_eq!(allowed, 25, "exact atomic token bucket capacity=25");
    assert_eq!(denied, 75, "exact 75 denials under 100-way burst");

    let _ = shutdown_tx.send(());
    server.await.expect("join").expect("clean shutdown");
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn redis_lua_sliding_window_concurrency_burst_zero_overspend() {
    let _guard = SCRIPT_CACHE_LOCK.read().await;
    let prefix = unique_prefix("sw_burst");
    let (base_url, shutdown_tx, server) = spawn_live_server(&prefix).await;
    let client = reqwest::Client::new();

    let create = client
        .post(format!("{base_url}/v1/rules"))
        .json(&json!({
            "id": "burst-sw",
            "algorithm": {
                "type": "sliding_window",
                "limit": 20,
                "window_ms": 60_000
            }
        }))
        .send()
        .await
        .expect("create sw burst rule");
    assert_eq!(create.status(), reqwest::StatusCode::CREATED);

    let mut handles = Vec::with_capacity(100);
    for _ in 0..100 {
        let c = client.clone();
        let url = format!("{base_url}/v1/evaluate");
        handles.push(tokio::spawn(async move {
            let resp = c
                .post(url)
                .json(&json!({
                    "rule_id": "burst-sw",
                    "subject": "hot-webhook",
                    "cost": 1
                }))
                .send()
                .await
                .expect("sw burst eval");
            let status = resp.status();
            let has_retry_after = resp.headers().contains_key("retry-after");
            (status, has_retry_after)
        }));
    }

    let mut allowed = 0_usize;
    let mut denied = 0_usize;
    for h in handles {
        let (status, has_retry_after) = h.await.expect("join");
        match status {
            reqwest::StatusCode::OK => allowed += 1,
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                assert!(has_retry_after);
                denied += 1;
            }
            other => panic!("unexpected status: {other}"),
        }
    }

    assert_eq!(allowed, 20, "exact atomic sliding window limit=20");
    assert_eq!(denied, 80, "exact 80 denials under 100-way burst");

    let _ = shutdown_tx.send(());
    server.await.expect("join").expect("clean shutdown");
}

#[tokio::test]
#[ignore = "requires live Redis; run with `make test-live`"]
async fn redis_lua_weighted_concurrency_burst_respects_budget() {
    let _guard = SCRIPT_CACHE_LOCK.read().await;
    let prefix = unique_prefix("weighted_burst");
    let (base_url, shutdown_tx, server) = spawn_live_server(&prefix).await;
    let client = reqwest::Client::new();

    let create = client
        .post(format!("{base_url}/v1/rules"))
        .json(&json!({
            "id": "weighted-tb",
            "algorithm": {
                "type": "token_bucket",
                "capacity": 20,
                "refill_tokens": 1,
                "refill_interval_ms": 60_000
            }
        }))
        .send()
        .await
        .expect("create weighted rule");
    assert_eq!(create.status(), reqwest::StatusCode::CREATED);

    // 50 concurrent requests each requesting cost=3 against capacity=20 -> exactly 6 succeed (18 spent, 2 left).
    let mut handles = Vec::with_capacity(50);
    for _ in 0..50 {
        let c = client.clone();
        let url = format!("{base_url}/v1/evaluate");
        handles.push(tokio::spawn(async move {
            c.post(url)
                .json(&json!({
                    "rule_id": "weighted-tb",
                    "subject": "llm-tenant",
                    "cost": 3
                }))
                .send()
                .await
                .expect("weighted eval")
                .status()
        }));
    }

    let mut allowed = 0_usize;
    let mut denied = 0_usize;
    for h in handles {
        match h.await.expect("join") {
            reqwest::StatusCode::OK => allowed += 1,
            reqwest::StatusCode::TOO_MANY_REQUESTS => denied += 1,
            other => panic!("unexpected status: {other}"),
        }
    }

    assert_eq!(allowed, 6, "floor(20 / 3) == 6 allowed with zero overspend");
    assert_eq!(denied, 44);

    // Exactly 2 tokens remain: cost=2 succeeds, then cost=1 returns 429.
    let rem_ok = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({ "rule_id": "weighted-tb", "subject": "llm-tenant", "cost": 2 }))
        .send()
        .await
        .expect("remaining 2");
    assert_eq!(rem_ok.status(), reqwest::StatusCode::OK);

    let rem_denied = client
        .post(format!("{base_url}/v1/evaluate"))
        .json(&json!({ "rule_id": "weighted-tb", "subject": "llm-tenant", "cost": 1 }))
        .send()
        .await
        .expect("exhausted");
    assert_eq!(rem_denied.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    let _ = shutdown_tx.send(());
    server.await.expect("join").expect("clean shutdown");
}
