use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::Serialize;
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
pub const DEFAULT_REDIS_KEY_PREFIX: &str = "tg";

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

#[derive(Clone, PartialEq, Eq)]
pub struct RedisConfig {
    pub url: String,
    pub connect_timeout_ms: u64,
    pub healthcheck_timeout_ms: u64,
    pub key_prefix: String,
}

impl RedisConfig {
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.connect_timeout_ms)
    }

    pub fn healthcheck_timeout(&self) -> Duration {
        Duration::from_millis(self.healthcheck_timeout_ms)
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
            .field("key_prefix", &self.key_prefix)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryConfig {
    pub log_level: String,
    pub log_format: LogFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub redis: RedisConfig,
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
        let host = read_non_empty_string(&lookup, "APP_HOST", DEFAULT_APP_HOST)?;
        let port = read_parsed_u16(&lookup, "APP_PORT", DEFAULT_APP_PORT)?;
        if port == 0 {
            return Err(ConfigError::InvalidValue {
                key: "APP_PORT",
                value: port.to_string(),
                reason: "port must be between 1 and 65535".to_owned(),
            });
        }

        let region = read_identifier(
            &lookup,
            "APP_REGION",
            DEFAULT_APP_REGION,
            |c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'),
            "region must contain only ASCII letters, digits, '-' or '_'",
        )?;
        let instance_id = read_identifier(
            &lookup,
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
            &lookup,
            "SHUTDOWN_TIMEOUT_SECS",
            DEFAULT_SHUTDOWN_TIMEOUT_SECS,
            1,
            300,
        )?;

        let redis_url = read_non_empty_string(&lookup, "REDIS_URL", DEFAULT_REDIS_URL)?;
        validate_redis_url(&redis_url)?;

        let connect_timeout_ms = read_bounded_u64(
            &lookup,
            "REDIS_CONNECT_TIMEOUT_MS",
            DEFAULT_REDIS_CONNECT_TIMEOUT_MS,
            1,
            60_000,
        )?;
        let healthcheck_timeout_ms = read_bounded_u64(
            &lookup,
            "REDIS_HEALTHCHECK_TIMEOUT_MS",
            DEFAULT_REDIS_HEALTHCHECK_TIMEOUT_MS,
            1,
            30_000,
        )?;
        let key_prefix = read_identifier(
            &lookup,
            "REDIS_KEY_PREFIX",
            DEFAULT_REDIS_KEY_PREFIX,
            |c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'),
            "key_prefix must contain only ASCII letters, digits, '-', '_' or ':'",
        )?;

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

        Ok(Self {
            server: ServerConfig {
                host,
                port,
                region,
                instance_id,
                environment,
                shutdown_timeout_secs,
            },
            redis: RedisConfig {
                url: redis_url,
                connect_timeout_ms,
                healthcheck_timeout_ms,
                key_prefix,
            },
            telemetry: TelemetryConfig {
                log_level,
                log_format,
            },
        })
    }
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
        assert_eq!(cfg.redis.key_prefix, "tg");

        assert_eq!(cfg.telemetry.log_level, DEFAULT_LOG_LEVEL);
        assert_eq!(cfg.telemetry.log_format, LogFormat::Pretty);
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
