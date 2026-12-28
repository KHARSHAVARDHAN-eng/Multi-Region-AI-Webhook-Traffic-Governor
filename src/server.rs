use std::future::{Future, IntoFuture};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::{get, post};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::api;
use crate::config::{AppConfig, LogFormat, TelemetryConfig};
use crate::health;
use crate::quota::{
    LeaseBackend, QuotaBackend, QuotaEngine, RedisLeaseBackend, RedisQuotaBackend, SystemClock,
    UnavailableQuotaBackend,
};
use crate::redis::{LiveRedisProbe, RedisHealthProbe};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub redis: Arc<dyn RedisHealthProbe>,
    pub quota: QuotaEngine,
    pub started_at: Instant,
}

impl AppState {
    pub fn new(config: AppConfig, redis: Arc<dyn RedisHealthProbe>) -> Self {
        let backend: Arc<dyn QuotaBackend> =
            Arc::new(UnavailableQuotaBackend::new("quota backend not configured"));
        Self::with_quota_backend(config, redis, backend)
    }

    pub fn from_live_redis(config: AppConfig, probe: Arc<LiveRedisProbe>) -> Self {
        let backend: Arc<dyn QuotaBackend> = Arc::new(RedisQuotaBackend::new(
            Arc::clone(&probe),
            config.redis.key_prefix.clone(),
            config.redis.eval_timeout(),
        ));
        let lease_backend: Arc<dyn LeaseBackend> = Arc::new(RedisLeaseBackend::new(
            Arc::clone(&probe),
            config.redis.key_prefix.clone(),
            config.redis.eval_timeout(),
        ));
        let quota = QuotaEngine::with_backends(
            &config.quota,
            backend,
            lease_backend,
            Arc::new(SystemClock),
        );
        let health_probe: Arc<dyn RedisHealthProbe> = probe;
        Self::with_quota_engine(config, health_probe, quota)
    }

    pub fn with_quota_backend(
        config: AppConfig,
        redis: Arc<dyn RedisHealthProbe>,
        backend: Arc<dyn QuotaBackend>,
    ) -> Self {
        let quota = QuotaEngine::new(&config.quota, backend);
        Self::with_quota_engine(config, redis, quota)
    }

    pub fn with_quota_engine(
        config: AppConfig,
        redis: Arc<dyn RedisHealthProbe>,
        quota: QuotaEngine,
    ) -> Self {
        Self {
            config: Arc::new(config),
            redis,
            quota,
            started_at: Instant::now(),
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health::healthz))
        .route("/v1/rules", post(api::upsert_rule).get(api::list_rules))
        .route("/v1/rules/{id}", get(api::get_rule))
        .route("/v1/evaluate", post(api::evaluate_quota))
        .route("/v1/leases/acquire", post(api::acquire_lease))
        .route("/v1/leases/{id}/release", post(api::release_lease))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn serve_with_shutdown<F>(
    listener: TcpListener,
    router: Router,
    shutdown_signal: F,
    shutdown_timeout: Duration,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (tx, rx) = oneshot::channel::<()>();

    let server = axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = rx.await;
        })
        .into_future();

    tokio::pin!(server);

    tokio::select! {
        res = &mut server => {
            return res;
        }
        () = shutdown_signal => {
            tracing::info!(
                timeout_secs = shutdown_timeout.as_secs(),
                "Draining in-flight HTTP requests before shutdown"
            );
            let _ = tx.send(());
        }
    }

    if let Ok(res) = tokio::time::timeout(shutdown_timeout, server).await {
        res?;
        tracing::info!("HTTP server drained cleanly and shut down");
        Ok(())
    } else {
        tracing::warn!(
            timeout_secs = shutdown_timeout.as_secs(),
            "Graceful shutdown deadline exceeded while draining connections"
        );
        Ok(())
    }
}

pub fn init_tracing(telemetry: &TelemetryConfig) {
    let filter = EnvFilter::try_new(&telemetry.log_level)
        .unwrap_or_else(|_| EnvFilter::new("info,traffic_governor=info"));

    match telemetry.log_format {
        LogFormat::Json => {
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(tracing_subscriber::fmt::layer().json())
                .try_init();
        }
        LogFormat::Pretty => {
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(tracing_subscriber::fmt::layer().compact())
                .try_init();
        }
    }
}
