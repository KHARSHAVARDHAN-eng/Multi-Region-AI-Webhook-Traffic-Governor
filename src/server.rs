use std::future::{Future, IntoFuture};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::{AppConfig, LogFormat, TelemetryConfig};
use crate::health;
use crate::redis::RedisHealthProbe;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub redis: Arc<dyn RedisHealthProbe>,
    pub started_at: Instant,
}

impl AppState {
    pub fn new(config: AppConfig, redis: Arc<dyn RedisHealthProbe>) -> Self {
        Self {
            config: Arc::new(config),
            redis,
            started_at: Instant::now(),
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health::healthz))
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
