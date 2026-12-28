use std::collections::HashMap;
use std::net::TcpListener as StdTcpListener;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};
use tower::ServiceExt;
use traffic_governor::redis::BoxFuture;
use traffic_governor::{
    AppConfig, AppState, CheckStatus, HealthResponse, HealthStatus, LiveRedisProbe,
    RedisCheckError, RedisHealthProbe, build_router, serve_with_shutdown,
};

struct StubRedisProbe {
    result: Result<Duration, RedisCheckError>,
}

impl RedisHealthProbe for StubRedisProbe {
    fn ping(&self) -> BoxFuture<'_, Result<Duration, RedisCheckError>> {
        let result = self.result.clone();
        Box::pin(async move { result })
    }
}

struct DelayedRedisProbe {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl RedisHealthProbe for DelayedRedisProbe {
    fn ping(&self) -> BoxFuture<'_, Result<Duration, RedisCheckError>> {
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            let start = Instant::now();
            entered.notify_one();
            release.notified().await;
            Ok(start.elapsed())
        })
    }
}

fn test_config(overrides: &[(&str, &str)]) -> AppConfig {
    let vars: HashMap<&str, &str> = overrides.iter().copied().collect();
    AppConfig::from_map(&vars).expect("test config should be valid")
}

fn reserve_unused_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("should bind ephemeral port");
    listener
        .local_addr()
        .expect("should read local addr")
        .port()
}

#[tokio::test]
async fn healthz_returns_200_when_redis_is_healthy() {
    let config = test_config(&[
        ("APP_REGION", "ap-south-1"),
        ("APP_INSTANCE_ID", "tg-test-01"),
    ]);
    let probe = Arc::new(StubRedisProbe {
        result: Ok(Duration::from_millis(3)),
    });
    let app = build_router(AppState::new(config, probe));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("router should respond");

    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = response
        .into_body()
        .collect()
        .await
        .expect("body should collect")
        .to_bytes();
    let payload: HealthResponse =
        serde_json::from_slice(&body_bytes).expect("response should be valid JSON");

    assert_eq!(payload.status, HealthStatus::Ok);
    assert_eq!(payload.service, "traffic-governor");
    assert_eq!(payload.region, "ap-south-1");
    assert_eq!(payload.instance_id, "tg-test-01");
    assert_eq!(payload.checks.redis.status, CheckStatus::Ok);
    assert_eq!(payload.checks.redis.latency_ms, 3);
    assert_eq!(payload.checks.redis.error, None);
}

#[tokio::test]
async fn healthz_returns_503_when_redis_connection_fails() {
    let config = test_config(&[]);
    let probe = Arc::new(StubRedisProbe {
        result: Err(RedisCheckError::Connection("connection refused".to_owned())),
    });
    let app = build_router(AppState::new(config, probe));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("router should respond");

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let body_bytes = response
        .into_body()
        .collect()
        .await
        .expect("body should collect")
        .to_bytes();
    let payload: HealthResponse =
        serde_json::from_slice(&body_bytes).expect("response should be valid JSON");

    assert_eq!(payload.status, HealthStatus::Unhealthy);
    assert_eq!(payload.checks.redis.status, CheckStatus::Error);
    assert!(
        payload
            .checks
            .redis
            .error
            .as_deref()
            .is_some_and(|msg| msg.contains("connection refused"))
    );
}

#[tokio::test]
async fn healthz_returns_503_when_redis_probe_times_out() {
    let config = test_config(&[]);
    let probe = Arc::new(StubRedisProbe {
        result: Err(RedisCheckError::Timeout { timeout_ms: 1000 }),
    });
    let app = build_router(AppState::new(config, probe));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("router should respond");

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let body_bytes = response
        .into_body()
        .collect()
        .await
        .expect("body should collect")
        .to_bytes();
    let payload: HealthResponse =
        serde_json::from_slice(&body_bytes).expect("response should be valid JSON");

    assert_eq!(payload.status, HealthStatus::Unhealthy);
    assert_eq!(payload.checks.redis.status, CheckStatus::Error);
    assert!(
        payload
            .checks
            .redis
            .error
            .as_deref()
            .is_some_and(|msg| msg.contains("timed out"))
    );
}

#[tokio::test]
async fn healthz_returns_503_against_unreachable_live_redis_endpoint() {
    let unused_redis_port = reserve_unused_port();
    let redis_url = format!("redis://127.0.0.1:{unused_redis_port}/0");

    let config = test_config(&[
        ("REDIS_URL", &redis_url),
        ("REDIS_CONNECT_TIMEOUT_MS", "250"),
        ("REDIS_HEALTHCHECK_TIMEOUT_MS", "400"),
    ]);

    let probe = Arc::new(LiveRedisProbe::new(&config.redis).expect("valid redis client URL"));
    let app = build_router(AppState::new(config, probe));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("should bind test server");
    let addr = listener.local_addr().expect("should read server addr");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(serve_with_shutdown(
        listener,
        app,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(5),
    ));

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .expect("HTTP request should succeed");

    assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let payload: HealthResponse = resp.json().await.expect("valid health JSON");
    assert_eq!(payload.status, HealthStatus::Unhealthy);
    assert_eq!(payload.checks.redis.status, CheckStatus::Error);
    assert!(payload.checks.redis.error.is_some());

    let _ = shutdown_tx.send(());
    server_task
        .await
        .expect("server task should not panic")
        .expect("server should shut down cleanly");
}

#[tokio::test]
async fn graceful_shutdown_drains_inflight_request_before_exiting() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let probe = Arc::new(DelayedRedisProbe {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });

    let config = test_config(&[]);
    let app = build_router(AppState::new(config, probe));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("should bind test server");
    let addr = listener.local_addr().expect("should read server addr");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(serve_with_shutdown(
        listener,
        app,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(5),
    ));

    let client = reqwest::Client::new();
    let request_task = tokio::spawn(async move {
        client
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .expect("in-flight request should complete during graceful drain")
    });

    // Wait until the handler is actively executing inside the server.
    entered.notified().await;

    // Trigger shutdown while the HTTP request is still in-flight.
    let _ = shutdown_tx.send(());

    // Give the server a brief moment to enter draining mode, then release the handler.
    tokio::time::sleep(Duration::from_millis(50)).await;
    release.notify_one();

    let resp = request_task.await.expect("request task should complete");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let payload: HealthResponse = resp.json().await.expect("valid health JSON");
    assert_eq!(payload.status, HealthStatus::Ok);

    // Server should exit cleanly after the in-flight request finishes.
    tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("server should stop promptly after draining")
        .expect("server task should not panic")
        .expect("server should exit without I/O error");
}

#[cfg(unix)]
#[tokio::test]
async fn binary_exits_cleanly_on_sigterm() {
    let app_port = reserve_unused_port();
    let unused_redis_port = reserve_unused_port();
    let bin = env!("CARGO_BIN_EXE_traffic-governor");

    let mut child = Command::new(bin)
        .env("APP_HOST", "127.0.0.1")
        .env("APP_PORT", app_port.to_string())
        .env(
            "REDIS_URL",
            format!("redis://127.0.0.1:{unused_redis_port}/0"),
        )
        .env("REDIS_CONNECT_TIMEOUT_MS", "200")
        .env("REDIS_HEALTHCHECK_TIMEOUT_MS", "250")
        .env("SHUTDOWN_TIMEOUT_SECS", "5")
        .env("LOG_FORMAT", "json")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("should spawn traffic-governor binary");

    let client = reqwest::Client::new();
    let health_url = format!("http://127.0.0.1:{app_port}/healthz");

    let mut ready = false;
    for _ in 0..40 {
        if let Ok(resp) = client.get(&health_url).send().await
            && matches!(
                resp.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE | reqwest::StatusCode::OK
            )
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "binary did not begin serving /healthz in time");

    // Send real SIGTERM to the child process.
    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("should invoke kill -TERM");
    assert!(kill_status.success(), "kill -TERM command failed");

    let exit_status = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .expect("binary did not exit within 5s after SIGTERM")
    .expect("wait task panicked")
    .expect("waiting on child failed");

    assert!(
        exit_status.success(),
        "expected exit status 0 on SIGTERM, got: {exit_status}"
    );
}

#[tokio::test]
#[ignore = "requires live Redis container; run with `make test-live`"]
async fn live_redis_healthz_returns_200() {
    let redis_url =
        std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6381/0".to_owned());

    let config = test_config(&[("REDIS_URL", &redis_url)]);
    let probe = Arc::new(LiveRedisProbe::new(&config.redis).expect("valid redis URL"));
    probe.warm_up().await;

    let app = build_router(AppState::new(config, probe));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("should bind test server");
    let addr = listener.local_addr().expect("should read server addr");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(serve_with_shutdown(
        listener,
        app,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(5),
    ));

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .expect("HTTP request to /healthz should succeed");

    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let payload: HealthResponse = resp.json().await.expect("valid health JSON");
    assert_eq!(payload.status, HealthStatus::Ok);
    assert_eq!(payload.checks.redis.status, CheckStatus::Ok);
    assert_eq!(payload.checks.redis.error, None);

    let _ = shutdown_tx.send(());
    server_task
        .await
        .expect("server task should not panic")
        .expect("server should shut down cleanly");
}
