use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use thiserror::Error;
use tokio::sync::RwLock;

use crate::config::RedisConfig;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RedisCheckError {
    #[error("redis healthcheck timed out after {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },
    #[error("redis connection error: {0}")]
    Connection(String),
    #[error("unexpected PING response from redis: {0:?}")]
    UnexpectedResponse(String),
}

pub trait RedisHealthProbe: Send + Sync {
    fn ping(&self) -> BoxFuture<'_, Result<Duration, RedisCheckError>>;
}

#[derive(Clone)]
pub struct LiveRedisProbe {
    client: redis::Client,
    manager: Arc<RwLock<Option<ConnectionManager>>>,
    connect_timeout: Duration,
    healthcheck_timeout: Duration,
}

impl LiveRedisProbe {
    pub fn new(config: &RedisConfig) -> Result<Self, redis::RedisError> {
        let client = redis::Client::open(config.url.as_str())?;
        Ok(Self {
            client,
            manager: Arc::new(RwLock::new(None)),
            connect_timeout: config.connect_timeout(),
            healthcheck_timeout: config.healthcheck_timeout(),
        })
    }

    pub async fn warm_up(&self) {
        match tokio::time::timeout(self.connect_timeout, self.ensure_manager()).await {
            Ok(Ok(_)) => {
                tracing::info!("Established initial Redis connection");
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    error = %err,
                    "Redis unavailable during startup; /healthz will report unhealthy until Redis recovers"
                );
            }
            Err(_) => {
                tracing::warn!(
                    timeout_ms = self.connect_timeout.as_millis(),
                    "Timed out connecting to Redis during startup; /healthz will report unhealthy until Redis recovers"
                );
            }
        }
    }

    pub(crate) async fn get_connection(&self) -> Result<ConnectionManager, RedisCheckError> {
        self.ensure_manager().await
    }

    pub(crate) async fn reset_connection(&self) {
        self.clear_manager().await;
    }

    async fn ensure_manager(&self) -> Result<ConnectionManager, RedisCheckError> {
        {
            let guard = self.manager.read().await;
            if let Some(existing) = guard.as_ref() {
                return Ok(existing.clone());
            }
        }

        let manager_config = ConnectionManagerConfig::new()
            .set_connection_timeout(self.connect_timeout)
            .set_response_timeout(self.healthcheck_timeout)
            .set_number_of_retries(0);

        let created = ConnectionManager::new_with_config(self.client.clone(), manager_config)
            .await
            .map_err(|err| RedisCheckError::Connection(err.to_string()))?;

        let mut guard = self.manager.write().await;
        *guard = Some(created.clone());
        Ok(created)
    }

    async fn clear_manager(&self) {
        let mut guard = self.manager.write().await;
        *guard = None;
    }

    async fn ping_inner(&self) -> Result<Duration, RedisCheckError> {
        let started = Instant::now();
        let mut conn = self.ensure_manager().await?;

        let response: Result<String, redis::RedisError> =
            redis::cmd("PING").query_async(&mut conn).await;

        match response {
            Ok(pong) if pong.eq_ignore_ascii_case("PONG") => Ok(started.elapsed()),
            Ok(other) => Err(RedisCheckError::UnexpectedResponse(other)),
            Err(err) => {
                // Drop cached manager so subsequent probes open a fresh connection once Redis recovers.
                self.clear_manager().await;
                Err(RedisCheckError::Connection(err.to_string()))
            }
        }
    }
}

impl RedisHealthProbe for LiveRedisProbe {
    fn ping(&self) -> BoxFuture<'_, Result<Duration, RedisCheckError>> {
        Box::pin(async move {
            let timeout_ms =
                u64::try_from(self.healthcheck_timeout.as_millis()).unwrap_or(u64::MAX);

            if let Ok(result) =
                tokio::time::timeout(self.healthcheck_timeout, self.ping_inner()).await
            {
                result
            } else {
                self.clear_manager().await;
                Err(RedisCheckError::Timeout { timeout_ms })
            }
        })
    }
}
