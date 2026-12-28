use std::sync::Arc;

use tokio::net::TcpListener;
use traffic_governor::{
    AppConfig, AppState, LiveRedisProbe, LogRedactor, build_router, init_tracing_with_redactor,
    serve_with_shutdown, shutdown_signal,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();

    let config = AppConfig::from_env()?;
    let redactor = LogRedactor::new(config.auth.api_keys.clone());
    init_tracing_with_redactor(&config.telemetry, redactor);

    tracing::info!(
        service = env!("CARGO_PKG_NAME"),
        version = env!("CARGO_PKG_VERSION"),
        environment = %config.server.environment,
        region = %config.server.region,
        instance_id = %config.server.instance_id,
        bind_addr = %config.server.bind_addr(),
        redis_url = %config.redis.redacted_url(),
        default_failure_mode = %config.quota.default_failure_mode,
        auth_enabled = config.auth.is_enabled(),
        audit_redis_stream = config.audit.redis_stream_enabled,
        "Starting Traffic Governor"
    );

    let redis_probe = Arc::new(LiveRedisProbe::new(&config.redis)?);
    redis_probe.warm_up().await;

    let shutdown_timeout = config.server.shutdown_timeout();
    let bind_addr = config.server.bind_addr();

    let state = AppState::from_live_redis(config, redis_probe);
    let router = build_router(state);

    let listener = TcpListener::bind(&bind_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(%local_addr, "HTTP server listening");

    serve_with_shutdown(listener, router, shutdown_signal(), shutdown_timeout).await?;

    Ok(())
}
