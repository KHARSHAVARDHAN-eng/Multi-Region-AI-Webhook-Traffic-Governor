use std::time::Instant;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::server::AppState;

pub const SERVICE_NAME: &str = env!("CARGO_PKG_NAME");
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    Ok,
    Unhealthy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyCheck {
    pub status: CheckStatus,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthChecks {
    pub redis: DependencyCheck,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: HealthStatus,
    pub service: String,
    pub version: String,
    pub region: String,
    pub instance_id: String,
    pub uptime_seconds: u64,
    pub checks: HealthChecks,
}

pub async fn healthz(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let check_started = Instant::now();
    let uptime_seconds = state.started_at.elapsed().as_secs();

    match state.redis.ping().await {
        Ok(latency) => {
            let latency_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX);
            let body = HealthResponse {
                status: HealthStatus::Ok,
                service: SERVICE_NAME.to_owned(),
                version: SERVICE_VERSION.to_owned(),
                region: state.config.server.region.clone(),
                instance_id: state.config.server.instance_id.clone(),
                uptime_seconds,
                checks: HealthChecks {
                    redis: DependencyCheck {
                        status: CheckStatus::Ok,
                        latency_ms,
                        error: None,
                    },
                },
            };
            (StatusCode::OK, Json(body))
        }
        Err(err) => {
            let latency_ms = u64::try_from(check_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            tracing::warn!(error = %err, latency_ms, "Redis health check failed");
            let body = HealthResponse {
                status: HealthStatus::Unhealthy,
                service: SERVICE_NAME.to_owned(),
                version: SERVICE_VERSION.to_owned(),
                region: state.config.server.region.clone(),
                instance_id: state.config.server.instance_id.clone(),
                uptime_seconds,
                checks: HealthChecks {
                    redis: DependencyCheck {
                        status: CheckStatus::Error,
                        latency_ms,
                        error: Some(err.to_string()),
                    },
                },
            };
            (StatusCode::SERVICE_UNAVAILABLE, Json(body))
        }
    }
}
