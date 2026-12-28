use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub const DEFAULT_APP_HOST: &str = "0.0.0.0";
pub const DEFAULT_APP_PORT: u16 = 8082;
pub const DEFAULT_APP_REGION: &str = "us-east-1";
pub const DEFAULT_APP_INSTANCE_ID: &str = "traffic-governor-local";
pub const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u64 = 15;

pub const DEFAULT_REDIS_URL: &str = "redis://127.0.0.1:6381/0";
pub const DEFAULT_REDIS_CONNECT_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_REDIS_HEALTHCHECK_TIMEOUT_MS: u64 = 1_000;
pub const DEFAULT_REDIS_EVAL_TIMEOUT_MS: u64 = 250;
pub const DEFAULT_REDIS_KEY_PREFIX: &str = "tg";

pub const DEFAULT_FALLBACK_MAX_ENTRIES: usize = 10_000;
pub const DEFAULT_FALLBACK_CAPACITY_RATIO_PCT: u8 = 100;

pub const DEFAULT_AUDIT_RING_CAPACITY: usize = 1_024;
pub const DEFAULT_AUDIT_CHANNEL_CAPACITY: usize = 1_024;
pub const DEFAULT_AUDIT_REDIS_STREAM_MAXLEN: usize = 10_000;

pub const DEFAULT_CB_FAILURE_THRESHOLD: u32 = 5;
pub const DEFAULT_CB_OPEN_DURATION_MS: u64 = 5_000;
pub const DEFAULT_CB_HALF_OPEN_MAX_PROBES: u32 = 1;
pub const DEFAULT_CB_HALF_OPEN_SUCCESS_THRESHOLD: u32 = 2;

pub const DEFAULT_BP_MAX_IN_FLIGHT: usize = 256;
pub const DEFAULT_BP_MAX_QUEUE_DEPTH: usize = 64;
pub const DEFAULT_BP_QUEUE_TIMEOUT_MS: u64 = 200;

pub const DEFAULT_LOG_LEVEL: &str = "info,traffic_governor=debug";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("invalid value for {key} ({value:?}): {reason}")]
    InvalidValue {
        key: &'static str,
        value: String,
        reason: String,
    },
    #[error("invalid REDIS_URL: {reason}")]
    InvalidRedisUrl { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Development,
    Staging,
    Production,
}

impl FromStr for Environment {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "development" | "dev" | "local" => Ok(Self::Development),
            "staging" | "stage" => Ok(Self::Staging),
            "production" | "prod" => Ok(Self::Production),
            _ => Err("expected one of: development, staging, production".to_owned()),
        }
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Development => f.write_str("development"),
            Self::Staging => f.write_str("staging"),
            Self::Production => f.write_str("production"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Pretty,
    Json,
}

impl FromStr for LogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pretty" | "text" => Ok(Self::Pretty),
            "json" => Ok(Self::Json),
            _ => Err("expected one of: pretty, json".to_owned()),
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pretty => f.write_str("pretty"),
            Self::Json => f.write_str("json"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub region: String,
    pub instance_id: String,
    pub environment: Environment,
    pub shutdown_timeout_secs: u64,
}

impl ServerConfig {
    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn shutdown_timeout(&self) -> Duration {
        Duration::from_secs(self.shutdown_timeout_secs)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode {
    FailOpen,
    FailClosed,
}

impl FromStr for FailureMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fail_open" | "fail-open" | "open" => Ok(Self::FailOpen),
            "fail_closed" | "fail-closed" | "closed" => Ok(Self::FailClosed),
            _ => Err("expected one of: fail_open, fail_closed".to_owned()),
        }
    }
}

impl fmt::Display for FailureMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FailOpen => f.write_str("fail_open"),
            Self::FailClosed => f.write_str("fail_closed"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaConfig {
    pub default_failure_mode: FailureMode,
    pub fallback_max_entries: usize,
    pub fallback_capacity_ratio_pct: u8,
}

#[derive(Clone, PartialEq, Eq, Default)]
pub struct AuthConfig {
    pub api_keys: Vec<String>,
}

impl AuthConfig {
    pub fn is_enabled(&self) -> bool {
        !self.api_keys.is_empty()
    }
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthConfig")
            .field("enabled", &self.is_enabled())
            .field("key_count", &self.api_keys.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditConfig {
    pub ring_capacity: usize,
    pub channel_capacity: usize,
    pub redis_stream_enabled: bool,
    pub redis_stream_maxlen: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShedStatus {
    TooManyRequests,
    ServiceUnavailable,
}

impl FromStr for ShedStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "429" | "too_many_requests" => Ok(Self::TooManyRequests),
            "503" | "service_unavailable" => Ok(Self::ServiceUnavailable),
            _ => {
                Err("expected one of: 429, 503, too_many_requests, service_unavailable".to_owned())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResilienceConfig {
    pub cb_failure_threshold: u32,
    pub cb_open_duration_ms: u64,
    pub cb_half_open_max_probes: u32,
    pub cb_half_open_success_threshold: u32,
    pub bp_max_in_flight: usize,
    pub bp_max_queue_depth: usize,
    pub bp_queue_timeout_ms: u64,
    pub bp_shed_status: ShedStatus,
}

impl ResilienceConfig {
    pub fn cb_open_duration(&self) -> Duration {
        Duration::from_millis(self.cb_open_duration_ms)
    }

    pub fn bp_queue_timeout(&self) -> Duration {
        Duration::from_millis(self.bp_queue_timeout_ms)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RedisConfig {
    pub url: String,
    pub connect_timeout_ms: u64,
    pub healthcheck_timeout_ms: u64,
    pub eval_timeout_ms: u64,
    pub key_prefix: String,
}

impl RedisConfig {
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.connect_timeout_ms)
    }

    pub fn healthcheck_timeout(&self) -> Duration {
        Duration::from_millis(self.healthcheck_timeout_ms)
    }

    pub fn eval_timeout(&self) -> Duration {
        Duration::from_millis(self.eval_timeout_ms)
    }

    pub fn redacted_url(&self) -> String {
        redact_redis_url(&self.url)
    }
}

impl fmt::Debug for RedisConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisConfig")
            .field("url", &self.redacted_url())
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("healthcheck_timeout_ms", &self.healthcheck_timeout_ms)
            .field("eval_timeout_ms", &self.eval_timeout_ms)
            .field("key_prefix", &self.key_prefix)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryConfig {
    pub log_level: String,
    pub log_format: LogFormat,
    pub metrics_require_auth: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub redis: RedisConfig,
    pub quota: QuotaConfig,
    pub auth: AuthConfig,
    pub audit: AuditConfig,
    pub resilience: ResilienceConfig,
    pub telemetry: TelemetryConfig,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn from_map(vars: &HashMap<&str, &str>) -> Result<Self, ConfigError> {
        Self::from_lookup(|key| vars.get(key).map(|v| (*v).to_owned()))
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        Ok(Self {
            server: parse_server_config(&lookup)?,
            redis: parse_redis_config(&lookup)?,
            quota: parse_quota_config(&lookup)?,
            auth: parse_auth_config(&lookup)?,
            audit: parse_audit_config(&lookup)?,
            resilience: parse_resilience_config(&lookup)?,
            telemetry: parse_telemetry_config(&lookup)?,
        })
    }
}

fn parse_server_config<F>(lookup: &F) -> Result<ServerConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let host = read_non_empty_string(lookup, "APP_HOST", DEFAULT_APP_HOST)?;
    let port = read_parsed_u16(lookup, "APP_PORT", DEFAULT_APP_PORT)?;
    if port == 0 {
        return Err(ConfigError::InvalidValue {
            key: "APP_PORT",
            value: port.to_string(),
            reason: "port must be between 1 and 65535".to_owned(),
        });
    }

    let region = read_identifier(
        lookup,
        "APP_REGION",
        DEFAULT_APP_REGION,
        |c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'),
        "region must contain only ASCII letters, digits, '-' or '_'",
    )?;
    let instance_id = read_identifier(
        lookup,
        "APP_INSTANCE_ID",
        DEFAULT_APP_INSTANCE_ID,
        |c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'),
        "instance_id must contain only ASCII letters, digits, '-', '_' or '.'",
    )?;

    let environment = match lookup("APP_ENV") {
        Some(raw) if !raw.trim().is_empty() => {
            Environment::from_str(&raw).map_err(|reason| ConfigError::InvalidValue {
                key: "APP_ENV",
                value: raw,
                reason,
            })?
        }
        _ => Environment::Development,
    };

    let shutdown_timeout_secs = read_bounded_u64(
        lookup,
        "SHUTDOWN_TIMEOUT_SECS",
        DEFAULT_SHUTDOWN_TIMEOUT_SECS,
        1,
        300,
    )?;

    Ok(ServerConfig {
        host,
        port,
        region,
        instance_id,
        environment,
        shutdown_timeout_secs,
    })
}

fn parse_redis_config<F>(lookup: &F) -> Result<RedisConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let url = read_non_empty_string(lookup, "REDIS_URL", DEFAULT_REDIS_URL)?;
    validate_redis_url(&url)?;

    let connect_timeout_ms = read_bounded_u64(
        lookup,
        "REDIS_CONNECT_TIMEOUT_MS",
        DEFAULT_REDIS_CONNECT_TIMEOUT_MS,
        1,
        60_000,
    )?;
    let healthcheck_timeout_ms = read_bounded_u64(
        lookup,
        "REDIS_HEALTHCHECK_TIMEOUT_MS",
        DEFAULT_REDIS_HEALTHCHECK_TIMEOUT_MS,
        1,
        30_000,
    )?;
    let eval_timeout_ms = read_bounded_u64(
        lookup,
        "REDIS_EVAL_TIMEOUT_MS",
        DEFAULT_REDIS_EVAL_TIMEOUT_MS,
        10,
        30_000,
    )?;
    let key_prefix = read_identifier(
        lookup,
        "REDIS_KEY_PREFIX",
        DEFAULT_REDIS_KEY_PREFIX,
        |c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'),
        "key_prefix must contain only ASCII letters, digits, '-', '_' or ':'",
    )?;

    Ok(RedisConfig {
        url,
        connect_timeout_ms,
        healthcheck_timeout_ms,
        eval_timeout_ms,
        key_prefix,
    })
}

fn parse_quota_config<F>(lookup: &F) -> Result<QuotaConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let default_failure_mode = match lookup("QUOTA_DEFAULT_FAILURE_MODE") {
        Some(raw) if !raw.trim().is_empty() => {
            FailureMode::from_str(&raw).map_err(|reason| ConfigError::InvalidValue {
                key: "QUOTA_DEFAULT_FAILURE_MODE",
                value: raw,
                reason,
            })?
        }
        _ => FailureMode::FailClosed,
    };

    let fallback_max_entries_u64 = read_bounded_u64(
        lookup,
        "FALLBACK_MAX_ENTRIES",
        DEFAULT_FALLBACK_MAX_ENTRIES as u64,
        1,
        1_000_000,
    )?;
    let fallback_max_entries =
        usize::try_from(fallback_max_entries_u64).map_err(|_| ConfigError::InvalidValue {
            key: "FALLBACK_MAX_ENTRIES",
            value: fallback_max_entries_u64.to_string(),
            reason: "exceeds platform usize range".to_owned(),
        })?;

    let fallback_capacity_ratio_u64 = read_bounded_u64(
        lookup,
        "FALLBACK_CAPACITY_RATIO_PCT",
        u64::from(DEFAULT_FALLBACK_CAPACITY_RATIO_PCT),
        1,
        100,
    )?;
    let fallback_capacity_ratio_pct =
        u8::try_from(fallback_capacity_ratio_u64).unwrap_or(DEFAULT_FALLBACK_CAPACITY_RATIO_PCT);

    Ok(QuotaConfig {
        default_failure_mode,
        fallback_max_entries,
        fallback_capacity_ratio_pct,
    })
}

fn parse_auth_config<F>(lookup: &F) -> Result<AuthConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = lookup("AUTH_API_KEYS").or_else(|| lookup("AUTH_API_KEY"));
    let Some(raw_val) = raw else {
        return Ok(AuthConfig::default());
    };

    let mut api_keys = Vec::new();
    for piece in raw_val.split(',') {
        let trimmed = piece.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
            return Err(ConfigError::InvalidValue {
                key: "AUTH_API_KEYS",
                value: "<redacted>".to_owned(),
                reason: "each API key must be 1..=256 characters with no control characters"
                    .to_owned(),
            });
        }
        api_keys.push(trimmed.to_owned());
    }

    Ok(AuthConfig { api_keys })
}

fn parse_audit_config<F>(lookup: &F) -> Result<AuditConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let ring_capacity = read_bounded_usize(
        lookup,
        "AUDIT_RING_CAPACITY",
        DEFAULT_AUDIT_RING_CAPACITY,
        1,
        100_000,
    )?;
    let channel_capacity = read_bounded_usize(
        lookup,
        "AUDIT_CHANNEL_CAPACITY",
        DEFAULT_AUDIT_CHANNEL_CAPACITY,
        1,
        100_000,
    )?;
    let redis_stream_enabled = read_bool(lookup, "AUDIT_REDIS_STREAM_ENABLED", false)?;
    let redis_stream_maxlen = read_bounded_usize(
        lookup,
        "AUDIT_REDIS_STREAM_MAXLEN",
        DEFAULT_AUDIT_REDIS_STREAM_MAXLEN,
        10,
        1_000_000,
    )?;

    Ok(AuditConfig {
        ring_capacity,
        channel_capacity,
        redis_stream_enabled,
        redis_stream_maxlen,
    })
}

fn parse_resilience_config<F>(lookup: &F) -> Result<ResilienceConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let cb_failure_threshold = read_bounded_u32(
        lookup,
        "CB_FAILURE_THRESHOLD",
        DEFAULT_CB_FAILURE_THRESHOLD,
        1,
        1_000,
    )?;
    let cb_open_duration_ms = read_bounded_u64(
        lookup,
        "CB_OPEN_DURATION_MS",
        DEFAULT_CB_OPEN_DURATION_MS,
        50,
        300_000,
    )?;
    let cb_half_open_max_probes = read_bounded_u32(
        lookup,
        "CB_HALF_OPEN_MAX_PROBES",
        DEFAULT_CB_HALF_OPEN_MAX_PROBES,
        1,
        100,
    )?;
    let cb_half_open_success_threshold = read_bounded_u32(
        lookup,
        "CB_HALF_OPEN_SUCCESS_THRESHOLD",
        DEFAULT_CB_HALF_OPEN_SUCCESS_THRESHOLD,
        1,
        100,
    )?;
    let bp_max_in_flight = read_bounded_usize(
        lookup,
        "BP_MAX_IN_FLIGHT",
        DEFAULT_BP_MAX_IN_FLIGHT,
        1,
        100_000,
    )?;
    let bp_max_queue_depth = read_bounded_usize(
        lookup,
        "BP_MAX_QUEUE_DEPTH",
        DEFAULT_BP_MAX_QUEUE_DEPTH,
        0,
        100_000,
    )?;
    let bp_queue_timeout_ms = read_bounded_u64(
        lookup,
        "BP_QUEUE_TIMEOUT_MS",
        DEFAULT_BP_QUEUE_TIMEOUT_MS,
        1,
        60_000,
    )?;
    let bp_shed_status = match lookup("BP_SHED_STATUS") {
        Some(raw) if !raw.trim().is_empty() => {
            ShedStatus::from_str(&raw).map_err(|reason| ConfigError::InvalidValue {
                key: "BP_SHED_STATUS",
                value: raw,
                reason,
            })?
        }
        _ => ShedStatus::ServiceUnavailable,
    };

    Ok(ResilienceConfig {
        cb_failure_threshold,
        cb_open_duration_ms,
        cb_half_open_max_probes,
        cb_half_open_success_threshold,
        bp_max_in_flight,
        bp_max_queue_depth,
        bp_queue_timeout_ms,
        bp_shed_status,
    })
}

fn parse_telemetry_config<F>(lookup: &F) -> Result<TelemetryConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let log_level = lookup("RUST_LOG")
        .or_else(|| lookup("LOG_LEVEL"))
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_LOG_LEVEL.to_owned());

    let log_format = match lookup("LOG_FORMAT") {
        Some(raw) if !raw.trim().is_empty() => {
            LogFormat::from_str(&raw).map_err(|reason| ConfigError::InvalidValue {
                key: "LOG_FORMAT",
                value: raw,
                reason,
            })?
        }
        _ => LogFormat::Pretty,
    };

    let metrics_require_auth = read_bool(lookup, "METRICS_REQUIRE_AUTH", false)?;

    Ok(TelemetryConfig {
        log_level,
        log_format,
        metrics_require_auth,
    })
}

fn read_non_empty_string<F>(
    lookup: &F,
    key: &'static str,
    default: &str,
) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(key) {
        None => Ok(default.to_owned()),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Err(ConfigError::InvalidValue {
                    key,
                    value: raw,
                    reason: "must not be empty".to_owned(),
                })
            } else {
                Ok(trimmed.to_owned())
            }
        }
    }
}

fn read_identifier<F, P>(
    lookup: &F,
    key: &'static str,
    default: &str,
    predicate: P,
    reason: &str,
) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String>,
    P: Fn(char) -> bool,
{
    let value = read_non_empty_string(lookup, key, default)?;
    if !value.chars().all(predicate) {
        return Err(ConfigError::InvalidValue {
            key,
            value,
            reason: reason.to_owned(),
        });
    }
    Ok(value)
}

fn read_parsed_u16<F>(lookup: &F, key: &'static str, default: u16) -> Result<u16, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(key) {
        None => Ok(default),
        Some(raw) => {
            let trimmed = raw.trim();
            trimmed
                .parse::<u16>()
                .map_err(|_| ConfigError::InvalidValue {
                    key,
                    value: raw,
                    reason: "must be a valid unsigned 16-bit integer".to_owned(),
                })
        }
    }
}

fn read_bounded_u64<F>(
    lookup: &F,
    key: &'static str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let parsed = match lookup(key) {
        None => default,
        Some(raw) => raw
            .trim()
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidValue {
                key,
                value: raw,
                reason: "must be a valid positive integer".to_owned(),
            })?,
    };

    if parsed < min || parsed > max {
        return Err(ConfigError::InvalidValue {
            key,
            value: parsed.to_string(),
            reason: format!("must be between {min} and {max}"),
        });
    }
    Ok(parsed)
}

fn read_bounded_u32<F>(
    lookup: &F,
    key: &'static str,
    default: u32,
    min: u32,
    max: u32,
) -> Result<u32, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let val = read_bounded_u64(
        lookup,
        key,
        u64::from(default),
        u64::from(min),
        u64::from(max),
    )?;
    u32::try_from(val).map_err(|_| ConfigError::InvalidValue {
        key,
        value: val.to_string(),
        reason: "exceeds u32 range".to_owned(),
    })
}

fn read_bounded_usize<F>(
    lookup: &F,
    key: &'static str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let val = read_bounded_u64(lookup, key, default as u64, min as u64, max as u64)?;
    usize::try_from(val).map_err(|_| ConfigError::InvalidValue {
        key,
        value: val.to_string(),
        reason: "exceeds platform usize range".to_owned(),
    })
}

fn read_bool<F>(lookup: &F, key: &'static str, default: bool) -> Result<bool, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(key) {
        None => Ok(default),
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "" => Ok(default),
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" => Ok(false),
            _ => Err(ConfigError::InvalidValue {
                key,
                value: raw,
                reason: "expected boolean (true/false/1/0)".to_owned(),
            }),
        },
    }
}

fn validate_redis_url(raw: &str) -> Result<(), ConfigError> {
    let parsed = Url::parse(raw).map_err(|err| ConfigError::InvalidRedisUrl {
        reason: err.to_string(),
    })?;

    if !matches!(parsed.scheme(), "redis" | "rediss") {
        return Err(ConfigError::InvalidRedisUrl {
            reason: format!(
                "unsupported scheme {:?}; expected redis or rediss",
                parsed.scheme()
            ),
        });
    }

    if parsed.host_str().is_none() {
        return Err(ConfigError::InvalidRedisUrl {
            reason: "missing host".to_owned(),
        });
    }

    Ok(())
}

pub fn redact_redis_url(raw: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw) else {
        return "<invalid-redis-url>".to_owned();
    };
    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("***"));
    }
    parsed.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_defaults_when_env_is_empty() {
        let vars = HashMap::new();
        let cfg = AppConfig::from_map(&vars).expect("default config should load");

        assert_eq!(cfg.server.host, DEFAULT_APP_HOST);
        assert_eq!(cfg.server.port, 8082);
        assert_eq!(cfg.server.region, "us-east-1");
        assert_eq!(cfg.server.instance_id, "traffic-governor-local");
        assert_eq!(cfg.server.environment, Environment::Development);
        assert_eq!(cfg.server.shutdown_timeout_secs, 15);
        assert_eq!(cfg.server.bind_addr(), "0.0.0.0:8082");

        assert_eq!(cfg.redis.url, "redis://127.0.0.1:6381/0");
        assert_eq!(cfg.redis.connect_timeout_ms, 2_000);
        assert_eq!(cfg.redis.healthcheck_timeout_ms, 1_000);
        assert_eq!(cfg.redis.eval_timeout_ms, 250);
        assert_eq!(cfg.redis.key_prefix, "tg");

        assert_eq!(cfg.quota.default_failure_mode, FailureMode::FailClosed);
        assert_eq!(cfg.quota.fallback_max_entries, 10_000);
        assert_eq!(cfg.quota.fallback_capacity_ratio_pct, 100);

        assert_eq!(cfg.telemetry.log_level, DEFAULT_LOG_LEVEL);
        assert_eq!(cfg.telemetry.log_format, LogFormat::Pretty);
    }

    #[test]
    fn parses_quota_config_and_rejects_invalid_values() {
        let vars = HashMap::from([
            ("REDIS_EVAL_TIMEOUT_MS", "400"),
            ("QUOTA_DEFAULT_FAILURE_MODE", "fail_open"),
            ("FALLBACK_MAX_ENTRIES", "2048"),
            ("FALLBACK_CAPACITY_RATIO_PCT", "50"),
        ]);
        let cfg = AppConfig::from_map(&vars).expect("quota config should load");
        assert_eq!(cfg.redis.eval_timeout(), Duration::from_millis(400));
        assert_eq!(cfg.quota.default_failure_mode, FailureMode::FailOpen);
        assert_eq!(cfg.quota.fallback_max_entries, 2048);
        assert_eq!(cfg.quota.fallback_capacity_ratio_pct, 50);

        assert!(matches!(
            AppConfig::from_map(&HashMap::from([("QUOTA_DEFAULT_FAILURE_MODE", "maybe")])),
            Err(ConfigError::InvalidValue {
                key: "QUOTA_DEFAULT_FAILURE_MODE",
                ..
            })
        ));
        assert!(matches!(
            AppConfig::from_map(&HashMap::from([("FALLBACK_MAX_ENTRIES", "0")])),
            Err(ConfigError::InvalidValue {
                key: "FALLBACK_MAX_ENTRIES",
                ..
            })
        ));
        assert!(matches!(
            AppConfig::from_map(&HashMap::from([("FALLBACK_CAPACITY_RATIO_PCT", "101")])),
            Err(ConfigError::InvalidValue {
                key: "FALLBACK_CAPACITY_RATIO_PCT",
                ..
            })
        ));
        assert!(matches!(
            AppConfig::from_map(&HashMap::from([("REDIS_EVAL_TIMEOUT_MS", "5")])),
            Err(ConfigError::InvalidValue {
                key: "REDIS_EVAL_TIMEOUT_MS",
                ..
            })
        ));
    }

    #[test]
    fn parses_auth_audit_and_resilience_config_and_redacts_keys() {
        let defaults = AppConfig::from_map(&HashMap::new()).expect("defaults");
        assert!(!defaults.auth.is_enabled());
        assert_eq!(defaults.audit.ring_capacity, DEFAULT_AUDIT_RING_CAPACITY);
        assert!(!defaults.audit.redis_stream_enabled);
        assert_eq!(defaults.resilience.cb_failure_threshold, 5);
        assert_eq!(
            defaults.resilience.bp_shed_status,
            ShedStatus::ServiceUnavailable
        );

        let custom = AppConfig::from_map(&HashMap::from([
            ("AUTH_API_KEYS", "key-alpha, key-beta"),
            ("AUDIT_RING_CAPACITY", "128"),
            ("AUDIT_CHANNEL_CAPACITY", "64"),
            ("AUDIT_REDIS_STREAM_ENABLED", "true"),
            ("AUDIT_REDIS_STREAM_MAXLEN", "500"),
            ("CB_FAILURE_THRESHOLD", "3"),
            ("CB_OPEN_DURATION_MS", "2500"),
            ("CB_HALF_OPEN_MAX_PROBES", "2"),
            ("CB_HALF_OPEN_SUCCESS_THRESHOLD", "1"),
            ("BP_MAX_IN_FLIGHT", "32"),
            ("BP_MAX_QUEUE_DEPTH", "16"),
            ("BP_QUEUE_TIMEOUT_MS", "100"),
            ("BP_SHED_STATUS", "429"),
        ]))
        .expect("custom phase 4 config");

        assert!(custom.auth.is_enabled());
        assert_eq!(custom.auth.api_keys.len(), 2);
        let dbg = format!("{:?}", custom.auth);
        assert!(!dbg.contains("key-alpha") && !dbg.contains("key-beta"));
        assert_eq!(custom.audit.ring_capacity, 128);
        assert!(custom.audit.redis_stream_enabled);
        assert_eq!(custom.resilience.cb_failure_threshold, 3);
        assert_eq!(
            custom.resilience.bp_shed_status,
            ShedStatus::TooManyRequests
        );
    }

    #[test]
    fn parses_custom_environment_values() {
        let vars = HashMap::from([
            ("APP_HOST", "127.0.0.1"),
            ("APP_PORT", "9090"),
            ("APP_REGION", "eu-west-1"),
            ("APP_INSTANCE_ID", "tg-eu-01.prod"),
            ("APP_ENV", "production"),
            ("SHUTDOWN_TIMEOUT_SECS", "30"),
            ("REDIS_URL", "rediss://default:s3cr3t@redis.internal:6381/2"),
            ("REDIS_CONNECT_TIMEOUT_MS", "3500"),
            ("REDIS_HEALTHCHECK_TIMEOUT_MS", "1500"),
            ("REDIS_KEY_PREFIX", "tg:prod"),
            ("RUST_LOG", "warn,traffic_governor=info"),
            ("LOG_FORMAT", "json"),
        ]);

        let cfg = AppConfig::from_map(&vars).expect("custom config should load");

        assert_eq!(cfg.server.bind_addr(), "127.0.0.1:9090");
        assert_eq!(cfg.server.region, "eu-west-1");
        assert_eq!(cfg.server.instance_id, "tg-eu-01.prod");
        assert_eq!(cfg.server.environment, Environment::Production);
        assert_eq!(cfg.server.shutdown_timeout(), Duration::from_secs(30));
        assert_eq!(cfg.redis.connect_timeout(), Duration::from_millis(3500));
        assert_eq!(cfg.redis.healthcheck_timeout(), Duration::from_millis(1500));
        assert_eq!(cfg.redis.key_prefix, "tg:prod");
        assert_eq!(cfg.telemetry.log_level, "warn,traffic_governor=info");
        assert_eq!(cfg.telemetry.log_format, LogFormat::Json);
    }

    #[test]
    fn redacts_redis_password_in_debug_output() {
        let vars = HashMap::from([("REDIS_URL", "redis://admin:supersecret@127.0.0.1:6381/0")]);
        let cfg = AppConfig::from_map(&vars).expect("config should load");

        let debug_repr = format!("{:?}", cfg.redis);
        assert!(
            !debug_repr.contains("supersecret"),
            "password leaked in debug output: {debug_repr}"
        );
        assert!(debug_repr.contains("redis://admin:***@127.0.0.1:6381/0"));
    }

    #[test]
    fn rejects_zero_or_non_numeric_port() {
        let err_zero =
            AppConfig::from_map(&HashMap::from([("APP_PORT", "0")])).expect_err("port 0 invalid");
        assert!(matches!(
            err_zero,
            ConfigError::InvalidValue {
                key: "APP_PORT",
                ..
            }
        ));

        let err_bad = AppConfig::from_map(&HashMap::from([("APP_PORT", "not-a-port")]))
            .expect_err("non-numeric port invalid");
        assert!(matches!(
            err_bad,
            ConfigError::InvalidValue {
                key: "APP_PORT",
                ..
            }
        ));
    }

    #[test]
    fn rejects_invalid_redis_url_schemes_and_missing_hosts() {
        let err_http =
            AppConfig::from_map(&HashMap::from([("REDIS_URL", "http://127.0.0.1:6381")]))
                .expect_err("http scheme invalid for redis");
        assert!(matches!(err_http, ConfigError::InvalidRedisUrl { .. }));

        let err_no_host = AppConfig::from_map(&HashMap::from([("REDIS_URL", "redis:///0")]))
            .expect_err("missing host invalid for redis");
        assert!(matches!(err_no_host, ConfigError::InvalidRedisUrl { .. }));
    }

    #[test]
    fn rejects_out_of_bounds_timeouts_and_invalid_enums() {
        assert!(matches!(
            AppConfig::from_map(&HashMap::from([("SHUTDOWN_TIMEOUT_SECS", "0")])),
            Err(ConfigError::InvalidValue {
                key: "SHUTDOWN_TIMEOUT_SECS",
                ..
            })
        ));
        assert!(matches!(
            AppConfig::from_map(&HashMap::from([("REDIS_HEALTHCHECK_TIMEOUT_MS", "999999")])),
            Err(ConfigError::InvalidValue {
                key: "REDIS_HEALTHCHECK_TIMEOUT_MS",
                ..
            })
        ));
        assert!(matches!(
            AppConfig::from_map(&HashMap::from([("APP_ENV", "mars")])),
            Err(ConfigError::InvalidValue { key: "APP_ENV", .. })
        ));
        assert!(matches!(
            AppConfig::from_map(&HashMap::from([("LOG_FORMAT", "xml")])),
            Err(ConfigError::InvalidValue {
                key: "LOG_FORMAT",
                ..
            })
        ));
        assert!(matches!(
            AppConfig::from_map(&HashMap::from([("APP_REGION", "us east 1")])),
            Err(ConfigError::InvalidValue {
                key: "APP_REGION",
                ..
            })
        ));
    }
}
