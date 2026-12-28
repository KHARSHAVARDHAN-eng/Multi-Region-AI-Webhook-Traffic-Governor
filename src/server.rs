use std::future::{Future, IntoFuture};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::middleware;
use axum::routing::{get, post};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower_http::trace::TraceLayer;

use crate::api;
use crate::audit::AuditEmitter;
use crate::auth::{self, ApiKeyAuth};
use crate::config::{AppConfig, TelemetryConfig};
use crate::health;
use crate::logging::{self, LogRedactor};
use crate::metrics::MetricsRegistry;
use crate::quota::{
    LeaseBackend, QuotaBackend, QuotaEngine, RedisLeaseBackend, RedisQuotaBackend, SystemClock,
    UnavailableQuotaBackend,
};
use crate::redis::{LiveRedisProbe, RedisHealthProbe};
use crate::resilience::{
    self, BackpressureController, CircuitBreakingLeaseBackend, CircuitBreakingQuotaBackend,
    RedisCircuitBreaker,
};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub redis: Arc<dyn RedisHealthProbe>,
    pub quota: QuotaEngine,
    pub auth: ApiKeyAuth,
    pub audit: AuditEmitter,
    pub circuit_breaker: RedisCircuitBreaker,
    pub backpressure: BackpressureController,
    pub metrics: MetricsRegistry,
    pub redactor: LogRedactor,
    pub started_at: Instant,
}

impl AppState {
    pub fn new(config: AppConfig, redis: Arc<dyn RedisHealthProbe>) -> Self {
        let backend: Arc<dyn QuotaBackend> =
            Arc::new(UnavailableQuotaBackend::new("quota backend not configured"));
        Self::with_quota_backend(config, redis, backend)
    }

    pub fn from_live_redis(config: AppConfig, probe: Arc<LiveRedisProbe>) -> Self {
        let metrics = MetricsRegistry::new();
        let audit = AuditEmitter::with_redis_stream(
            &config.audit,
            config.server.region.clone(),
            config.server.instance_id.clone(),
            Arc::clone(&probe),
            config.redis.key_prefix.clone(),
            config.redis.eval_timeout(),
        );
        let circuit_breaker = RedisCircuitBreaker::new(&config.resilience, audit.clone())
            .with_metrics(metrics.clone());
        let raw_quota: Arc<dyn QuotaBackend> = Arc::new(
            RedisQuotaBackend::new(
                Arc::clone(&probe),
                config.redis.key_prefix.clone(),
                config.redis.eval_timeout(),
            )
            .with_metrics(metrics.clone()),
        );
        let raw_lease: Arc<dyn LeaseBackend> = Arc::new(
            RedisLeaseBackend::new(
                Arc::clone(&probe),
                config.redis.key_prefix.clone(),
                config.redis.eval_timeout(),
            )
            .with_metrics(metrics.clone()),
        );

        let quota_backend: Arc<dyn QuotaBackend> = Arc::new(CircuitBreakingQuotaBackend::new(
            raw_quota,
            circuit_breaker.clone(),
        ));
        let lease_backend: Arc<dyn LeaseBackend> = Arc::new(CircuitBreakingLeaseBackend::new(
            raw_lease,
            circuit_breaker.clone(),
        ));

        let quota = QuotaEngine::with_backends(
            &config.quota,
            quota_backend,
            lease_backend,
            Arc::new(SystemClock),
        )
        .with_audit(audit.clone())
        .with_metrics(metrics.clone());
        let health_probe: Arc<dyn RedisHealthProbe> = probe;

        Self::with_full_components(config, health_probe, quota, audit, circuit_breaker, metrics)
    }

    pub fn with_quota_backend(
        config: AppConfig,
        redis: Arc<dyn RedisHealthProbe>,
        backend: Arc<dyn QuotaBackend>,
    ) -> Self {
        let metrics = MetricsRegistry::new();
        let audit = AuditEmitter::in_memory(
            &config.audit,
            config.server.region.clone(),
            config.server.instance_id.clone(),
        );
        let circuit_breaker = RedisCircuitBreaker::new(&config.resilience, audit.clone())
            .with_metrics(metrics.clone());
        let quota = QuotaEngine::new(&config.quota, backend)
            .with_audit(audit.clone())
            .with_metrics(metrics.clone());
        Self::with_full_components(config, redis, quota, audit, circuit_breaker, metrics)
    }

    pub fn with_quota_engine(
        config: AppConfig,
        redis: Arc<dyn RedisHealthProbe>,
        quota: QuotaEngine,
    ) -> Self {
        let metrics = MetricsRegistry::new();
        let audit = AuditEmitter::in_memory(
            &config.audit,
            config.server.region.clone(),
            config.server.instance_id.clone(),
        );
        let circuit_breaker = RedisCircuitBreaker::new(&config.resilience, audit.clone())
            .with_metrics(metrics.clone());
        let quota = quota
            .with_audit(audit.clone())
            .with_metrics(metrics.clone());
        Self::with_full_components(config, redis, quota, audit, circuit_breaker, metrics)
    }

    pub fn with_components(
        config: AppConfig,
        redis: Arc<dyn RedisHealthProbe>,
        quota: QuotaEngine,
        audit: AuditEmitter,
        circuit_breaker: RedisCircuitBreaker,
    ) -> Self {
        let metrics = MetricsRegistry::new();
        let quota = quota.with_metrics(metrics.clone());
        let circuit_breaker = circuit_breaker.with_metrics(metrics.clone());
        Self::with_full_components(config, redis, quota, audit, circuit_breaker, metrics)
    }

    pub fn with_full_components(
        config: AppConfig,
        redis: Arc<dyn RedisHealthProbe>,
        quota: QuotaEngine,
        audit: AuditEmitter,
        circuit_breaker: RedisCircuitBreaker,
        metrics: MetricsRegistry,
    ) -> Self {
        let auth = ApiKeyAuth::from_config(&config.auth);
        let backpressure = BackpressureController::new(&config.resilience);
        let redactor = LogRedactor::new(config.auth.api_keys.clone());
        Self {
            config: Arc::new(config),
            redis,
            quota,
            auth,
            audit,
            circuit_breaker,
            backpressure,
            metrics,
            redactor,
            started_at: Instant::now(),
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    let protected_v1 = Router::new()
        .route("/v1/rules", post(api::upsert_rule).get(api::list_rules))
        .route("/v1/rules/{id}", get(api::get_rule))
        .route("/v1/evaluate", post(api::evaluate_quota))
        .route("/v1/leases/acquire", post(api::acquire_lease))
        .route("/v1/leases/{id}/release", post(api::release_lease))
        .route("/v1/audit/events", get(api::list_audit_events))
        .route("/v1/resilience/status", get(api::resilience_status))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            resilience::enforce_backpressure,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_api_key,
        ));

    let metrics_route = if state.config.telemetry.metrics_require_auth {
        Router::new()
            .route("/metrics", get(api::prometheus_metrics))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                auth::require_api_key,
            ))
    } else {
        Router::new().route("/metrics", get(api::prometheus_metrics))
    };

    Router::new()
        .route("/healthz", get(health::healthz))
        .merge(metrics_route)
        .merge(protected_v1)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            logging::request_context_and_metrics,
        ))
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
    logging::init_tracing_with_redactor(telemetry, LogRedactor::default());
}
