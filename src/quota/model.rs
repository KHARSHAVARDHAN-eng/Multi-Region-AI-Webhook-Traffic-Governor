use std::fmt;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use crate::config::FailureMode;

pub const MAX_LIMIT_VALUE: u64 = 100_000_000;
pub const MAX_WINDOW_MS: u64 = 86_400_000; // 24 hours; keeps capacity * interval within exact 53-bit Lua integers
pub const MAX_RULE_ID_LEN: usize = 128;
pub const MAX_SUBJECT_LEN: usize = 256;
pub const MAX_DESCRIPTION_LEN: usize = 512;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("invalid {field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QuotaAlgorithm {
    TokenBucket {
        capacity: u64,
        refill_tokens: u64,
        refill_interval_ms: u64,
    },
    SlidingWindow {
        limit: u64,
        window_ms: u64,
    },
}

impl QuotaAlgorithm {
    pub fn validate(&self) -> Result<(), ValidationError> {
        match *self {
            Self::TokenBucket {
                capacity,
                refill_tokens,
                refill_interval_ms,
            } => {
                if capacity == 0 || capacity > MAX_LIMIT_VALUE {
                    return Err(ValidationError::InvalidField {
                        field: "algorithm.capacity",
                        reason: format!("must be between 1 and {MAX_LIMIT_VALUE}"),
                    });
                }
                if refill_tokens == 0 || refill_tokens > MAX_LIMIT_VALUE {
                    return Err(ValidationError::InvalidField {
                        field: "algorithm.refill_tokens",
                        reason: format!("must be between 1 and {MAX_LIMIT_VALUE}"),
                    });
                }
                if refill_interval_ms == 0 || refill_interval_ms > MAX_WINDOW_MS {
                    return Err(ValidationError::InvalidField {
                        field: "algorithm.refill_interval_ms",
                        reason: format!("must be between 1 and {MAX_WINDOW_MS}"),
                    });
                }
                Ok(())
            }
            Self::SlidingWindow { limit, window_ms } => {
                if limit == 0 || limit > MAX_LIMIT_VALUE {
                    return Err(ValidationError::InvalidField {
                        field: "algorithm.limit",
                        reason: format!("must be between 1 and {MAX_LIMIT_VALUE}"),
                    });
                }
                if window_ms == 0 || window_ms > MAX_WINDOW_MS {
                    return Err(ValidationError::InvalidField {
                        field: "algorithm.window_ms",
                        reason: format!("must be between 1 and {MAX_WINDOW_MS}"),
                    });
                }
                Ok(())
            }
        }
    }

    pub fn limit(&self) -> u64 {
        match *self {
            Self::TokenBucket { capacity, .. } => capacity,
            Self::SlidingWindow { limit, .. } => limit,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::TokenBucket { .. } => "token_bucket",
            Self::SlidingWindow { .. } => "sliding_window",
        }
    }

    pub fn policy_header_value(&self) -> String {
        match *self {
            Self::TokenBucket {
                capacity,
                refill_tokens,
                refill_interval_ms,
            } => format!(
                "token_bucket;limit={capacity};refill={refill_tokens}/{refill_interval_ms}ms"
            ),
            Self::SlidingWindow { limit, window_ms } => {
                format!("sliding_window;limit={limit};window={window_ms}ms")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub id: String,
    pub algorithm: QuotaAlgorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_mode: Option<FailureMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl RuleSpec {
    pub fn normalized_and_validated(self) -> Result<Self, ValidationError> {
        let id = self.id.trim().to_owned();
        validate_rule_id(&id)?;
        self.algorithm.validate()?;

        let description = match self.description {
            Some(raw) => {
                let trimmed = raw.trim().to_owned();
                if trimmed.is_empty() {
                    None
                } else if trimmed.len() > MAX_DESCRIPTION_LEN {
                    return Err(ValidationError::InvalidField {
                        field: "description",
                        reason: format!("must be at most {MAX_DESCRIPTION_LEN} characters"),
                    });
                } else {
                    Some(trimmed)
                }
            }
            None => None,
        };

        Ok(Self {
            id,
            algorithm: self.algorithm,
            failure_mode: self.failure_mode,
            description,
        })
    }

    /// Computes a deterministic SHA-256 hex digest over the canonical spec representation.
    pub fn spec_hash(&self) -> String {
        #[derive(Serialize)]
        struct CanonicalSpec<'a> {
            id: &'a str,
            algorithm: QuotaAlgorithm,
            failure_mode: Option<FailureMode>,
            description: Option<&'a str>,
        }

        let canonical = CanonicalSpec {
            id: &self.id,
            algorithm: self.algorithm,
            failure_mode: self.failure_mode,
            description: self.description.as_deref(),
        };

        let bytes =
            serde_json::to_vec(&canonical).expect("canonical RuleSpec serialization cannot fail");
        sha256_hex(&bytes)
    }

    pub fn effective_failure_mode(&self, default_mode: FailureMode) -> FailureMode {
        self.failure_mode.unwrap_or(default_mode)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleRecord {
    pub id: String,
    pub spec_hash: String,
    pub version: u64,
    pub algorithm: QuotaAlgorithm,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_mode: Option<FailureMode>,
    pub effective_failure_mode: FailureMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl RuleRecord {
    pub fn from_spec(spec: RuleSpec, default_failure_mode: FailureMode, now_ms: u64) -> Self {
        let spec_hash = spec.spec_hash();
        let effective_failure_mode = spec.effective_failure_mode(default_failure_mode);
        Self {
            id: spec.id,
            spec_hash,
            version: 1,
            algorithm: spec.algorithm,
            failure_mode: spec.failure_mode,
            effective_failure_mode,
            description: spec.description,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        }
    }

    pub fn limit(&self) -> u64 {
        self.algorithm.limit()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertRuleRequest {
    pub id: String,
    pub algorithm: QuotaAlgorithm,
    #[serde(default)]
    pub failure_mode: Option<FailureMode>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub expected_spec_hash: Option<String>,
}

impl UpsertRuleRequest {
    pub fn into_spec_and_expected_hash(
        self,
    ) -> Result<(RuleSpec, Option<String>), ValidationError> {
        let expected = self
            .expected_spec_hash
            .map(|h| h.trim().to_owned())
            .filter(|h| !h.is_empty());

        let spec = RuleSpec {
            id: self.id,
            algorithm: self.algorithm,
            failure_mode: self.failure_mode,
            description: self.description,
        }
        .normalized_and_validated()?;

        Ok((spec, expected))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertRuleResponse {
    pub rule: RuleRecord,
    pub created: bool,
    pub idempotent_replay: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRulesResponse {
    pub rules: Vec<RuleRecord>,
    pub count: usize,
    pub default_failure_mode: FailureMode,
}

fn default_cost() -> u64 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateRequest {
    pub rule_id: String,
    pub subject: String,
    #[serde(default = "default_cost")]
    pub cost: u64,
}

impl EvaluateRequest {
    pub fn normalized_and_validated(self) -> Result<Self, ValidationError> {
        let rule_id = self.rule_id.trim().to_owned();
        validate_rule_id(&rule_id)?;

        let subject = self.subject.trim().to_owned();
        if subject.is_empty() || subject.len() > MAX_SUBJECT_LEN {
            return Err(ValidationError::InvalidField {
                field: "subject",
                reason: format!("must be between 1 and {MAX_SUBJECT_LEN} characters"),
            });
        }
        if subject.chars().any(char::is_control) {
            return Err(ValidationError::InvalidField {
                field: "subject",
                reason: "must not contain control characters".to_owned(),
            });
        }

        if self.cost == 0 || self.cost > MAX_LIMIT_VALUE {
            return Err(ValidationError::InvalidField {
                field: "cost",
                reason: format!("must be between 1 and {MAX_LIMIT_VALUE}"),
            });
        }

        Ok(Self {
            rule_id,
            subject,
            cost: self.cost,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionSource {
    Redis,
    MemoryFallback,
    FailClosed,
}

impl fmt::Display for DecisionSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Redis => f.write_str("redis"),
            Self::MemoryFallback => f.write_str("memory_fallback"),
            Self::FailClosed => f.write_str("fail_closed"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateDecision {
    pub allowed: bool,
    pub rule_id: String,
    pub subject: String,
    pub cost: u64,
    pub limit: u64,
    pub remaining: u64,
    pub reset_after_ms: u64,
    pub reset_at_unix_secs: u64,
    pub retry_after_ms: u64,
    pub degraded: bool,
    pub source: DecisionSource,
    pub failure_mode: FailureMode,
    pub algorithm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl EvaluateDecision {
    pub fn retry_after_secs(&self) -> u64 {
        if self.allowed {
            0
        } else {
            self.retry_after_ms.div_ceil(1_000).max(1)
        }
    }
}

pub fn validate_rule_id(id: &str) -> Result<(), ValidationError> {
    if id.is_empty() || id.len() > MAX_RULE_ID_LEN {
        return Err(ValidationError::InvalidField {
            field: "id",
            reason: format!("must be between 1 and {MAX_RULE_ID_LEN} characters"),
        });
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(ValidationError::InvalidField {
            field: "id",
            reason: "must contain only ASCII letters, digits, '-', '_', '.', or ':'".to_owned(),
        });
    }
    Ok(())
}

pub fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_hash_is_deterministic_and_sensitive_to_changes() {
        let spec_a = RuleSpec {
            id: "openai-rpm".to_owned(),
            algorithm: QuotaAlgorithm::TokenBucket {
                capacity: 100,
                refill_tokens: 10,
                refill_interval_ms: 1_000,
            },
            failure_mode: Some(FailureMode::FailClosed),
            description: Some("OpenAI RPM".to_owned()),
        };
        let spec_a_copy = spec_a.clone();
        let spec_b = RuleSpec {
            algorithm: QuotaAlgorithm::TokenBucket {
                capacity: 120,
                refill_tokens: 10,
                refill_interval_ms: 1_000,
            },
            ..spec_a.clone()
        };

        assert_eq!(spec_a.spec_hash(), spec_a_copy.spec_hash());
        assert_eq!(spec_a.spec_hash().len(), 64);
        assert_ne!(spec_a.spec_hash(), spec_b.spec_hash());
    }

    #[test]
    fn validates_algorithms_and_identifiers() {
        assert!(
            QuotaAlgorithm::TokenBucket {
                capacity: 0,
                refill_tokens: 1,
                refill_interval_ms: 1000
            }
            .validate()
            .is_err()
        );
        assert!(
            QuotaAlgorithm::SlidingWindow {
                limit: 10,
                window_ms: 0
            }
            .validate()
            .is_err()
        );
        assert!(validate_rule_id("valid.rule:v1_a-b").is_ok());
        assert!(validate_rule_id("bad rule id").is_err());
        assert!(validate_rule_id("").is_err());
    }
}
