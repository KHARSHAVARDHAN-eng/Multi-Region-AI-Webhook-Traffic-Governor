use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use redis::aio::ConnectionManager;
use thiserror::Error;

use crate::quota::lua::{CompiledLuaScript, SLIDING_WINDOW_LUA, TOKEN_BUCKET_LUA};
use crate::quota::model::{QuotaAlgorithm, RuleRecord, sha256_hex};
use crate::redis::{BoxFuture, LiveRedisProbe};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QuotaBackendError {
    #[error("quota backend timed out after {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },
    #[error("quota backend unavailable: {0}")]
    Unavailable(String),
    #[error("invalid response from quota backend: {0}")]
    InvalidResponse(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendEvalOutcome {
    pub allowed: bool,
    pub limit: u64,
    pub remaining: u64,
    pub retry_after_ms: u64,
    pub reset_after_ms: u64,
    pub now_ms: u64,
}

pub trait QuotaBackend: Send + Sync {
    fn evaluate<'a>(
        &'a self,
        rule: &'a RuleRecord,
        subject: &'a str,
        cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>>;
}

/// Default backend used when constructing minimal `AppState` in health-only tests.
pub struct UnavailableQuotaBackend {
    reason: String,
}

impl UnavailableQuotaBackend {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl QuotaBackend for UnavailableQuotaBackend {
    fn evaluate<'a>(
        &'a self,
        _rule: &'a RuleRecord,
        _subject: &'a str,
        _cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        let reason = self.reason.clone();
        Box::pin(async move { Err(QuotaBackendError::Unavailable(reason)) })
    }
}

pub struct RedisQuotaBackend {
    probe: Arc<LiveRedisProbe>,
    key_prefix: String,
    eval_timeout: Duration,
    token_bucket_script: CompiledLuaScript,
    sliding_window_script: CompiledLuaScript,
    noscript_reloads: AtomicU64,
}

impl RedisQuotaBackend {
    pub fn new(
        probe: Arc<LiveRedisProbe>,
        key_prefix: impl Into<String>,
        eval_timeout: Duration,
    ) -> Self {
        Self {
            probe,
            key_prefix: key_prefix.into(),
            eval_timeout,
            token_bucket_script: CompiledLuaScript::new("token_bucket", TOKEN_BUCKET_LUA),
            sliding_window_script: CompiledLuaScript::new("sliding_window", SLIDING_WINDOW_LUA),
            noscript_reloads: AtomicU64::new(0),
        }
    }

    pub fn token_bucket_sha1(&self) -> &str {
        &self.token_bucket_script.sha1
    }

    pub fn sliding_window_sha1(&self) -> &str {
        &self.sliding_window_script.sha1
    }

    pub fn noscript_reloads(&self) -> u64 {
        self.noscript_reloads.load(Ordering::Relaxed)
    }

    /// Evaluates a rule with an optional explicit `now_ms` override (`0` uses Redis server `TIME`).
    pub async fn evaluate_at(
        &self,
        rule: &RuleRecord,
        subject: &str,
        cost: u64,
        override_now_ms: u64,
    ) -> Result<BackendEvalOutcome, QuotaBackendError> {
        let timeout_ms = u64::try_from(self.eval_timeout.as_millis()).unwrap_or(u64::MAX);

        if let Ok(result) = tokio::time::timeout(
            self.eval_timeout,
            self.evaluate_inner(rule, subject, cost, override_now_ms),
        )
        .await
        {
            result
        } else {
            self.probe.reset_connection().await;
            Err(QuotaBackendError::Timeout { timeout_ms })
        }
    }

    async fn evaluate_inner(
        &self,
        rule: &RuleRecord,
        subject: &str,
        cost: u64,
        override_now_ms: u64,
    ) -> Result<BackendEvalOutcome, QuotaBackendError> {
        let mut conn = self
            .probe
            .get_connection()
            .await
            .map_err(|err| QuotaBackendError::Unavailable(err.to_string()))?;

        let subject_hash = sha256_hex(subject.as_bytes());
        let spec_tag = &rule.spec_hash[..12.min(rule.spec_hash.len())];
        let hash_tag = format!("{}:{spec_tag}:{}", rule.id, &subject_hash[..24]);

        let raw = match rule.algorithm {
            QuotaAlgorithm::TokenBucket {
                capacity,
                refill_tokens,
                refill_interval_ms,
            } => {
                let key = format!("{}:tb:{{{hash_tag}}}", self.key_prefix);
                let keys = [key.as_str()];
                let args = [
                    capacity,
                    refill_tokens,
                    refill_interval_ms,
                    cost,
                    override_now_ms,
                ];
                self.evalsha_with_fallback(&mut conn, &self.token_bucket_script, &keys, &args)
                    .await?
            }
            QuotaAlgorithm::SlidingWindow { limit, window_ms } => {
                let zkey = format!("{}:sw:{{{hash_tag}}}:z", self.key_prefix);
                let seq_key = format!("{}:sw:{{{hash_tag}}}:seq", self.key_prefix);
                let keys = [zkey.as_str(), seq_key.as_str()];
                let args = [limit, window_ms, cost, override_now_ms];
                self.evalsha_with_fallback(&mut conn, &self.sliding_window_script, &keys, &args)
                    .await?
            }
        };

        parse_lua_outcome(&raw, rule.limit())
    }

    async fn evalsha_with_fallback(
        &self,
        conn: &mut ConnectionManager,
        script: &CompiledLuaScript,
        keys: &[&str],
        args: &[u64],
    ) -> Result<Vec<i64>, QuotaBackendError> {
        match run_evalsha(conn, &script.sha1, keys, args).await {
            Ok(values) => Ok(values),
            Err(err) if is_noscript_error(&err) => {
                tracing::debug!(
                    script = script.name,
                    sha1 = %script.sha1,
                    "Redis returned NOSCRIPT; loading script via SCRIPT LOAD and retrying EVALSHA"
                );
                let loaded_sha: String = redis::cmd("SCRIPT")
                    .arg("LOAD")
                    .arg(script.source)
                    .query_async(conn)
                    .await
                    .map_err(|load_err| QuotaBackendError::Unavailable(load_err.to_string()))?;

                self.noscript_reloads.fetch_add(1, Ordering::Relaxed);

                run_evalsha(conn, &loaded_sha, keys, args)
                    .await
                    .map_err(|retry_err| QuotaBackendError::Unavailable(retry_err.to_string()))
            }
            Err(err) => {
                self.probe.reset_connection().await;
                Err(QuotaBackendError::Unavailable(err.to_string()))
            }
        }
    }
}

impl QuotaBackend for RedisQuotaBackend {
    fn evaluate<'a>(
        &'a self,
        rule: &'a RuleRecord,
        subject: &'a str,
        cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        Box::pin(async move { self.evaluate_at(rule, subject, cost, 0).await })
    }
}

async fn run_evalsha(
    conn: &mut ConnectionManager,
    sha1: &str,
    keys: &[&str],
    args: &[u64],
) -> Result<Vec<i64>, redis::RedisError> {
    let mut cmd = redis::cmd("EVALSHA");
    cmd.arg(sha1).arg(keys.len());
    for key in keys {
        cmd.arg(*key);
    }
    for arg in args {
        cmd.arg(*arg);
    }
    cmd.query_async(conn).await
}

fn is_noscript_error(err: &redis::RedisError) -> bool {
    err.code() == Some("NOSCRIPT") || err.to_string().contains("NOSCRIPT")
}

fn parse_lua_outcome(values: &[i64], limit: u64) -> Result<BackendEvalOutcome, QuotaBackendError> {
    if values.len() != 5 {
        return Err(QuotaBackendError::InvalidResponse(format!(
            "expected 5 elements from Lua script, got {}",
            values.len()
        )));
    }

    let allowed = values[0] != 0;
    let remaining = u64::try_from(values[1].max(0)).unwrap_or(0);
    let retry_after_ms = u64::try_from(values[2].max(0)).unwrap_or(0);
    let reset_after_ms = u64::try_from(values[3].max(0)).unwrap_or(0);
    let now_ms = u64::try_from(values[4].max(0)).unwrap_or(0);

    Ok(BackendEvalOutcome {
        allowed,
        limit,
        remaining,
        retry_after_ms,
        reset_after_ms,
        now_ms,
    })
}
