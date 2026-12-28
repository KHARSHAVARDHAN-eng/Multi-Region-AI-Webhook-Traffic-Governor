use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use redis::aio::ConnectionManager;
use thiserror::Error;

use crate::metrics::MetricsRegistry;
use crate::quota::lua::{
    CompiledLuaScript, LEASE_ACQUIRE_LUA, LEASE_RELEASE_LUA, SLIDING_WINDOW_LUA, TOKEN_BUCKET_LUA,
};
use crate::quota::model::{QuotaAlgorithm, RuleRecord, sha256_hex};
use crate::redis::{BoxFuture, LiveRedisProbe};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QuotaBackendError {
    #[error("quota backend timed out after {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },
    #[error("quota backend circuit breaker is open (retry after {retry_after_ms}ms)")]
    CircuitOpen { retry_after_ms: u64 },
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseAcquireParams<'a> {
    pub rule: &'a RuleRecord,
    pub subject: &'a str,
    pub lease_id: &'a str,
    pub max_concurrency: u64,
    pub cost: u64,
    pub ttl_ms: u64,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendLeaseOutcome {
    pub acquired: bool,
    pub max_concurrency: u64,
    pub in_flight: u64,
    pub remaining: u64,
    pub expires_at_ms: u64,
    pub retry_after_ms: u64,
    pub reclaimed_expired: u64,
    pub now_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendReleaseOutcome {
    pub released: bool,
    pub in_flight: u64,
    pub now_ms: u64,
}

pub trait QuotaBackend: Send + Sync {
    fn evaluate<'a>(
        &'a self,
        rule: &'a RuleRecord,
        subject: &'a str,
        cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>>;

    fn evaluate_dry_run<'a>(
        &'a self,
        rule: &'a RuleRecord,
        subject: &'a str,
        cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        self.evaluate(rule, subject, cost)
    }
}

pub trait LeaseBackend: Send + Sync {
    fn acquire<'a>(
        &'a self,
        params: LeaseAcquireParams<'a>,
    ) -> BoxFuture<'a, Result<BackendLeaseOutcome, QuotaBackendError>>;

    fn release<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<BackendReleaseOutcome, QuotaBackendError>>;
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

pub struct UnavailableLeaseBackend {
    reason: String,
}

impl UnavailableLeaseBackend {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl LeaseBackend for UnavailableLeaseBackend {
    fn acquire<'a>(
        &'a self,
        _params: LeaseAcquireParams<'a>,
    ) -> BoxFuture<'a, Result<BackendLeaseOutcome, QuotaBackendError>> {
        let reason = self.reason.clone();
        Box::pin(async move { Err(QuotaBackendError::Unavailable(reason)) })
    }

    fn release<'a>(
        &'a self,
        _lease_id: &'a str,
    ) -> BoxFuture<'a, Result<BackendReleaseOutcome, QuotaBackendError>> {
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
    metrics: Option<MetricsRegistry>,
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
            metrics: None,
        }
    }

    #[must_use]
    pub fn with_metrics(mut self, metrics: MetricsRegistry) -> Self {
        self.metrics = Some(metrics);
        self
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
        dry_run: bool,
    ) -> Result<BackendEvalOutcome, QuotaBackendError> {
        let timeout_ms = u64::try_from(self.eval_timeout.as_millis()).unwrap_or(u64::MAX);

        if let Ok(result) = tokio::time::timeout(
            self.eval_timeout,
            self.evaluate_inner(rule, subject, cost, override_now_ms, dry_run),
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
        dry_run: bool,
    ) -> Result<BackendEvalOutcome, QuotaBackendError> {
        let mut conn = self
            .probe
            .get_connection()
            .await
            .map_err(|err| QuotaBackendError::Unavailable(err.to_string()))?;

        let hash_tag = build_hash_tag(rule, subject);
        let dry_run_flag = if dry_run { "1" } else { "0" };

        let raw = match rule.algorithm {
            QuotaAlgorithm::TokenBucket {
                capacity,
                refill_tokens,
                refill_interval_ms,
            } => {
                let key = format!("{}:tb:{{{hash_tag}}}", self.key_prefix);
                let keys = [key.as_str()];
                let arg_strings = [
                    capacity.to_string(),
                    refill_tokens.to_string(),
                    refill_interval_ms.to_string(),
                    cost.to_string(),
                    override_now_ms.to_string(),
                    dry_run_flag.to_owned(),
                ];
                let args: Vec<&str> = arg_strings.iter().map(String::as_str).collect();
                evalsha_with_fallback(
                    &mut conn,
                    &self.probe,
                    &self.token_bucket_script,
                    &self.noscript_reloads,
                    self.metrics.as_ref(),
                    &keys,
                    &args,
                )
                .await?
            }
            QuotaAlgorithm::SlidingWindow { limit, window_ms } => {
                let zkey = format!("{}:sw:{{{hash_tag}}}:z", self.key_prefix);
                let seq_key = format!("{}:sw:{{{hash_tag}}}:seq", self.key_prefix);
                let keys = [zkey.as_str(), seq_key.as_str()];
                let arg_strings = [
                    limit.to_string(),
                    window_ms.to_string(),
                    cost.to_string(),
                    override_now_ms.to_string(),
                    dry_run_flag.to_owned(),
                ];
                let args: Vec<&str> = arg_strings.iter().map(String::as_str).collect();
                evalsha_with_fallback(
                    &mut conn,
                    &self.probe,
                    &self.sliding_window_script,
                    &self.noscript_reloads,
                    self.metrics.as_ref(),
                    &keys,
                    &args,
                )
                .await?
            }
        };

        parse_lua_outcome(&raw, rule.limit())
    }
}

impl QuotaBackend for RedisQuotaBackend {
    fn evaluate<'a>(
        &'a self,
        rule: &'a RuleRecord,
        subject: &'a str,
        cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        Box::pin(async move { self.evaluate_at(rule, subject, cost, 0, false).await })
    }

    fn evaluate_dry_run<'a>(
        &'a self,
        rule: &'a RuleRecord,
        subject: &'a str,
        cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        Box::pin(async move { self.evaluate_at(rule, subject, cost, 0, true).await })
    }
}

pub struct RedisLeaseBackend {
    probe: Arc<LiveRedisProbe>,
    key_prefix: String,
    eval_timeout: Duration,
    acquire_script: CompiledLuaScript,
    release_script: CompiledLuaScript,
    noscript_reloads: AtomicU64,
    metrics: Option<MetricsRegistry>,
}

impl RedisLeaseBackend {
    pub fn new(
        probe: Arc<LiveRedisProbe>,
        key_prefix: impl Into<String>,
        eval_timeout: Duration,
    ) -> Self {
        Self {
            probe,
            key_prefix: key_prefix.into(),
            eval_timeout,
            acquire_script: CompiledLuaScript::new("lease_acquire", LEASE_ACQUIRE_LUA),
            release_script: CompiledLuaScript::new("lease_release", LEASE_RELEASE_LUA),
            noscript_reloads: AtomicU64::new(0),
            metrics: None,
        }
    }

    #[must_use]
    pub fn with_metrics(mut self, metrics: MetricsRegistry) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub fn noscript_reloads(&self) -> u64 {
        self.noscript_reloads.load(Ordering::Relaxed)
    }

    async fn acquire_inner(
        &self,
        params: LeaseAcquireParams<'_>,
        override_now_ms: u64,
    ) -> Result<BackendLeaseOutcome, QuotaBackendError> {
        let mut conn = self
            .probe
            .get_connection()
            .await
            .map_err(|err| QuotaBackendError::Unavailable(err.to_string()))?;

        let hash_tag = build_hash_tag(params.rule, params.subject);
        let zkey = format!("{}:lease:z:{{{hash_tag}}}", self.key_prefix);
        let meta_key = format!("{}:lease:meta:{}", self.key_prefix, params.lease_id);
        let keys = [zkey.as_str(), meta_key.as_str()];

        let max_conc_s = params.max_concurrency.to_string();
        let cost_s = params.cost.to_string();
        let ttl_s = params.ttl_ms.to_string();
        let dry_run_s = if params.dry_run { "1" } else { "0" };
        let now_s = override_now_ms.to_string();
        let args = [
            max_conc_s.as_str(),
            cost_s.as_str(),
            ttl_s.as_str(),
            params.lease_id,
            params.rule.id.as_str(),
            params.subject,
            dry_run_s,
            now_s.as_str(),
        ];

        let raw = evalsha_with_fallback(
            &mut conn,
            &self.probe,
            &self.acquire_script,
            &self.noscript_reloads,
            self.metrics.as_ref(),
            &keys,
            &args,
        )
        .await?;

        parse_lease_acquire_outcome(&raw, params.max_concurrency)
    }

    async fn release_inner(
        &self,
        lease_id: &str,
        override_now_ms: u64,
    ) -> Result<BackendReleaseOutcome, QuotaBackendError> {
        let mut conn = self
            .probe
            .get_connection()
            .await
            .map_err(|err| QuotaBackendError::Unavailable(err.to_string()))?;

        let meta_key = format!("{}:lease:meta:{lease_id}", self.key_prefix);
        let meta: Vec<Option<String>> = redis::cmd("HMGET")
            .arg(&meta_key)
            .arg("zkey")
            .arg("member")
            .query_async(&mut conn)
            .await
            .map_err(|err| QuotaBackendError::Unavailable(err.to_string()))?;

        let (Some(zkey), Some(member)) = (
            meta.first().and_then(Clone::clone),
            meta.get(1).and_then(Clone::clone),
        ) else {
            return Ok(BackendReleaseOutcome {
                released: false,
                in_flight: 0,
                now_ms: override_now_ms,
            });
        };

        let keys = [zkey.as_str(), meta_key.as_str()];
        let now_s = override_now_ms.to_string();
        let args = [member.as_str(), now_s.as_str()];

        let raw = evalsha_with_fallback(
            &mut conn,
            &self.probe,
            &self.release_script,
            &self.noscript_reloads,
            self.metrics.as_ref(),
            &keys,
            &args,
        )
        .await?;

        parse_lease_release_outcome(&raw)
    }
}

impl LeaseBackend for RedisLeaseBackend {
    fn acquire<'a>(
        &'a self,
        params: LeaseAcquireParams<'a>,
    ) -> BoxFuture<'a, Result<BackendLeaseOutcome, QuotaBackendError>> {
        Box::pin(async move {
            let timeout_ms = u64::try_from(self.eval_timeout.as_millis()).unwrap_or(u64::MAX);
            if let Ok(result) =
                tokio::time::timeout(self.eval_timeout, self.acquire_inner(params, 0)).await
            {
                result
            } else {
                self.probe.reset_connection().await;
                Err(QuotaBackendError::Timeout { timeout_ms })
            }
        })
    }

    fn release<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<BackendReleaseOutcome, QuotaBackendError>> {
        Box::pin(async move {
            let timeout_ms = u64::try_from(self.eval_timeout.as_millis()).unwrap_or(u64::MAX);
            if let Ok(result) =
                tokio::time::timeout(self.eval_timeout, self.release_inner(lease_id, 0)).await
            {
                result
            } else {
                self.probe.reset_connection().await;
                Err(QuotaBackendError::Timeout { timeout_ms })
            }
        })
    }
}

fn build_hash_tag(rule: &RuleRecord, subject: &str) -> String {
    let subject_hash = sha256_hex(subject.as_bytes());
    let spec_tag = &rule.spec_hash[..12.min(rule.spec_hash.len())];
    format!("{}:{spec_tag}:{}", rule.id, &subject_hash[..24])
}

async fn evalsha_with_fallback(
    conn: &mut ConnectionManager,
    probe: &LiveRedisProbe,
    script: &CompiledLuaScript,
    reloads: &AtomicU64,
    metrics: Option<&MetricsRegistry>,
    keys: &[&str],
    args: &[&str],
) -> Result<Vec<i64>, QuotaBackendError> {
    if let Some(m) = metrics {
        m.record_lua_evalsha(script.name);
    }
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

            reloads.fetch_add(1, Ordering::Relaxed);
            if let Some(m) = metrics {
                m.record_lua_noscript_reload(script.name);
            }

            run_evalsha(conn, &loaded_sha, keys, args)
                .await
                .map_err(|retry_err| QuotaBackendError::Unavailable(retry_err.to_string()))
        }
        Err(err) => {
            probe.reset_connection().await;
            Err(QuotaBackendError::Unavailable(err.to_string()))
        }
    }
}

async fn run_evalsha(
    conn: &mut ConnectionManager,
    sha1: &str,
    keys: &[&str],
    args: &[&str],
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

    Ok(BackendEvalOutcome {
        allowed: values[0] != 0,
        limit,
        remaining: u64::try_from(values[1].max(0)).unwrap_or(0),
        retry_after_ms: u64::try_from(values[2].max(0)).unwrap_or(0),
        reset_after_ms: u64::try_from(values[3].max(0)).unwrap_or(0),
        now_ms: u64::try_from(values[4].max(0)).unwrap_or(0),
    })
}

fn parse_lease_acquire_outcome(
    values: &[i64],
    max_concurrency: u64,
) -> Result<BackendLeaseOutcome, QuotaBackendError> {
    if values.len() != 7 {
        return Err(QuotaBackendError::InvalidResponse(format!(
            "expected 7 elements from lease acquire Lua script, got {}",
            values.len()
        )));
    }

    Ok(BackendLeaseOutcome {
        acquired: values[0] != 0,
        max_concurrency,
        in_flight: u64::try_from(values[1].max(0)).unwrap_or(0),
        remaining: u64::try_from(values[2].max(0)).unwrap_or(0),
        expires_at_ms: u64::try_from(values[3].max(0)).unwrap_or(0),
        retry_after_ms: u64::try_from(values[4].max(0)).unwrap_or(0),
        reclaimed_expired: u64::try_from(values[5].max(0)).unwrap_or(0),
        now_ms: u64::try_from(values[6].max(0)).unwrap_or(0),
    })
}

fn parse_lease_release_outcome(values: &[i64]) -> Result<BackendReleaseOutcome, QuotaBackendError> {
    if values.len() != 3 {
        return Err(QuotaBackendError::InvalidResponse(format!(
            "expected 3 elements from lease release Lua script, got {}",
            values.len()
        )));
    }

    Ok(BackendReleaseOutcome {
        released: values[0] != 0,
        in_flight: u64::try_from(values[1].max(0)).unwrap_or(0),
        now_ms: u64::try_from(values[2].max(0)).unwrap_or(0),
    })
}
