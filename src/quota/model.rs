use std::fmt;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use crate::config::FailureMode;
use crate::quota::dimensions::{
    CostWeights, DimensionKey, KeyStrategy, MatchedWeight, RequestDimensions,
    normalize_rule_dimensions,
};

pub const MAX_LIMIT_VALUE: u64 = 100_000_000;
pub const MAX_WINDOW_MS: u64 = 86_400_000; // 24 hours; keeps capacity * interval within exact 53-bit Lua integers
pub const MAX_RULE_ID_LEN: usize = 128;
pub const MAX_SUBJECT_LEN: usize = 256;
pub const MAX_DESCRIPTION_LEN: usize = 512;
pub const MAX_OWNER_LEN: usize = 128;
pub const MAX_LEASE_ID_LEN: usize = 128;

pub const MIN_LEASE_TTL_MS: u64 = 50;
pub const MAX_LEASE_TTL_MS: u64 = 3_600_000;
pub const DEFAULT_LEASE_TTL_MS: u64 = 30_000;
pub const MAX_CONCURRENCY_VALUE: u64 = 1_000_000;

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dimensions: Vec<DimensionKey>,
    #[serde(default)]
    pub key_strategy: KeyStrategy,
    #[serde(default, skip_serializing_if = "CostWeights::is_empty")]
    pub cost_weights: CostWeights,
    #[serde(default)]
    pub shadow_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_lease_ttl_ms: Option<u64>,
}

impl RuleSpec {
    pub fn simple(id: impl Into<String>, algorithm: QuotaAlgorithm) -> Self {
        Self {
            id: id.into(),
            algorithm,
            failure_mode: None,
            description: None,
            dimensions: Vec::new(),
            key_strategy: KeyStrategy::Composite,
            cost_weights: CostWeights::default(),
            shadow_mode: false,
            max_concurrency: None,
            default_lease_ttl_ms: None,
        }
    }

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

        let dimensions = normalize_rule_dimensions(self.dimensions, self.key_strategy);
        let cost_weights = self.cost_weights.normalized_and_validated()?;

        if let Some(max_conc) = self.max_concurrency
            && (max_conc == 0 || max_conc > MAX_CONCURRENCY_VALUE)
        {
            return Err(ValidationError::InvalidField {
                field: "max_concurrency",
                reason: format!("must be between 1 and {MAX_CONCURRENCY_VALUE}"),
            });
        }

        if let Some(ttl_ms) = self.default_lease_ttl_ms
            && !(MIN_LEASE_TTL_MS..=MAX_LEASE_TTL_MS).contains(&ttl_ms)
        {
            return Err(ValidationError::InvalidField {
                field: "default_lease_ttl_ms",
                reason: format!("must be between {MIN_LEASE_TTL_MS} and {MAX_LEASE_TTL_MS}"),
            });
        }

        Ok(Self {
            id,
            algorithm: self.algorithm,
            failure_mode: self.failure_mode,
            description,
            dimensions,
            key_strategy: self.key_strategy,
            cost_weights,
            shadow_mode: self.shadow_mode,
            max_concurrency: self.max_concurrency,
            default_lease_ttl_ms: self.default_lease_ttl_ms,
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
            dimensions: &'a [DimensionKey],
            key_strategy: KeyStrategy,
            cost_weights: &'a CostWeights,
            shadow_mode: bool,
            max_concurrency: Option<u64>,
            default_lease_ttl_ms: Option<u64>,
        }

        let canonical = CanonicalSpec {
            id: &self.id,
            algorithm: self.algorithm,
            failure_mode: self.failure_mode,
            description: self.description.as_deref(),
            dimensions: &self.dimensions,
            key_strategy: self.key_strategy,
            cost_weights: &self.cost_weights,
            shadow_mode: self.shadow_mode,
            max_concurrency: self.max_concurrency,
            default_lease_ttl_ms: self.default_lease_ttl_ms,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dimensions: Vec<DimensionKey>,
    #[serde(default)]
    pub key_strategy: KeyStrategy,
    #[serde(default, skip_serializing_if = "CostWeights::is_empty")]
    pub cost_weights: CostWeights,
    #[serde(default)]
    pub shadow_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_lease_ttl_ms: Option<u64>,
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
            dimensions: spec.dimensions,
            key_strategy: spec.key_strategy,
            cost_weights: spec.cost_weights,
            shadow_mode: spec.shadow_mode,
            max_concurrency: spec.max_concurrency,
            default_lease_ttl_ms: spec.default_lease_ttl_ms,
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
    pub dimensions: Vec<DimensionKey>,
    #[serde(default)]
    pub key_strategy: KeyStrategy,
    #[serde(default)]
    pub cost_weights: CostWeights,
    #[serde(default)]
    pub shadow_mode: bool,
    #[serde(default)]
    pub max_concurrency: Option<u64>,
    #[serde(default)]
    pub default_lease_ttl_ms: Option<u64>,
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
            dimensions: self.dimensions,
            key_strategy: self.key_strategy,
            cost_weights: self.cost_weights,
            shadow_mode: self.shadow_mode,
            max_concurrency: self.max_concurrency,
            default_lease_ttl_ms: self.default_lease_ttl_ms,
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
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub dimensions: Option<RequestDimensions>,
    #[serde(default = "default_cost")]
    pub cost: u64,
    #[serde(default)]
    pub shadow: bool,
    #[serde(default)]
    pub dry_run: bool,
}

impl EvaluateRequest {
    pub fn normalized_and_validated(self) -> Result<Self, ValidationError> {
        let rule_id = self.rule_id.trim().to_owned();
        validate_rule_id(&rule_id)?;

        let subject = validate_optional_subject(self.subject)?;
        let dimensions = match self.dimensions {
            Some(d) => {
                let norm = d.normalized_and_validated()?;
                if norm.is_empty() { None } else { Some(norm) }
            }
            None => None,
        };

        if subject.is_none() && dimensions.is_none() {
            return Err(ValidationError::InvalidField {
                field: "subject",
                reason: "either subject or dimensions must be provided".to_owned(),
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
            dimensions,
            cost: self.cost,
            shadow: self.shadow,
            dry_run: self.dry_run,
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

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateDecision {
    pub allowed: bool,
    #[serde(default)]
    pub would_allow: bool,
    #[serde(default)]
    pub shadow: bool,
    #[serde(default)]
    pub enforced: bool,
    pub rule_id: String,
    pub subject: String,
    #[serde(default = "default_cost")]
    pub base_cost: u64,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_weights: Vec<MatchedWeight>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimensions: Option<RequestDimensions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl EvaluateDecision {
    pub fn retry_after_secs(&self) -> u64 {
        if self.would_allow {
            0
        } else {
            self.retry_after_ms.div_ceil(1_000).max(1)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcquireLeaseRequest {
    pub rule_id: String,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub dimensions: Option<RequestDimensions>,
    #[serde(default = "default_cost")]
    pub cost: u64,
    #[serde(default)]
    pub max_concurrency: Option<u64>,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub shadow: bool,
    #[serde(default)]
    pub dry_run: bool,
}

impl AcquireLeaseRequest {
    pub fn normalized_and_validated(self) -> Result<Self, ValidationError> {
        let rule_id = self.rule_id.trim().to_owned();
        validate_rule_id(&rule_id)?;

        let subject = validate_optional_subject(self.subject)?;
        let dimensions = match self.dimensions {
            Some(d) => {
                let norm = d.normalized_and_validated()?;
                if norm.is_empty() { None } else { Some(norm) }
            }
            None => None,
        };

        if subject.is_none() && dimensions.is_none() {
            return Err(ValidationError::InvalidField {
                field: "subject",
                reason: "either subject or dimensions must be provided".to_owned(),
            });
        }

        if self.cost == 0 || self.cost > MAX_CONCURRENCY_VALUE {
            return Err(ValidationError::InvalidField {
                field: "cost",
                reason: format!("must be between 1 and {MAX_CONCURRENCY_VALUE}"),
            });
        }

        if let Some(mc) = self.max_concurrency
            && (mc == 0 || mc > MAX_CONCURRENCY_VALUE)
        {
            return Err(ValidationError::InvalidField {
                field: "max_concurrency",
                reason: format!("must be between 1 and {MAX_CONCURRENCY_VALUE}"),
            });
        }

        if let Some(ttl) = self.ttl_ms
            && !(MIN_LEASE_TTL_MS..=MAX_LEASE_TTL_MS).contains(&ttl)
        {
            return Err(ValidationError::InvalidField {
                field: "ttl_ms",
                reason: format!("must be between {MIN_LEASE_TTL_MS} and {MAX_LEASE_TTL_MS}"),
            });
        }

        let owner = match self.owner {
            Some(raw) => {
                let trimmed = raw.trim().to_owned();
                if trimmed.is_empty() {
                    None
                } else if trimmed.len() > MAX_OWNER_LEN || trimmed.chars().any(char::is_control) {
                    return Err(ValidationError::InvalidField {
                        field: "owner",
                        reason: format!(
                            "must be 1..={MAX_OWNER_LEN} characters with no control characters"
                        ),
                    });
                } else {
                    Some(trimmed)
                }
            }
            None => None,
        };

        Ok(Self {
            rule_id,
            subject,
            dimensions,
            cost: self.cost,
            max_concurrency: self.max_concurrency,
            ttl_ms: self.ttl_ms,
            owner,
            shadow: self.shadow,
            dry_run: self.dry_run,
        })
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseDecision {
    pub acquired: bool,
    pub would_acquire: bool,
    pub shadow: bool,
    pub enforced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    pub rule_id: String,
    pub subject: String,
    pub base_cost: u64,
    pub cost: u64,
    pub max_concurrency: u64,
    pub in_flight: u64,
    pub remaining: u64,
    pub ttl_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub retry_after_ms: u64,
    pub reclaimed_expired: u64,
    pub degraded: bool,
    pub source: DecisionSource,
    pub failure_mode: FailureMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_weights: Vec<MatchedWeight>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimensions: Option<RequestDimensions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl LeaseDecision {
    pub fn retry_after_secs(&self) -> u64 {
        if self.would_acquire {
            0
        } else {
            self.retry_after_ms.div_ceil(1_000).max(1)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseLeaseResponse {
    pub lease_id: String,
    pub released: bool,
    pub in_flight: u64,
    pub source: DecisionSource,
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

pub fn validate_lease_id(id: &str) -> Result<(), ValidationError> {
    if id.is_empty() || id.len() > MAX_LEASE_ID_LEN {
        return Err(ValidationError::InvalidField {
            field: "lease_id",
            reason: format!("must be between 1 and {MAX_LEASE_ID_LEN} characters"),
        });
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(ValidationError::InvalidField {
            field: "lease_id",
            reason: "must contain only ASCII letters, digits, '-', or '_'".to_owned(),
        });
    }
    Ok(())
}

fn validate_optional_subject(subject: Option<String>) -> Result<Option<String>, ValidationError> {
    let Some(raw) = subject else {
        return Ok(None);
    };
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_SUBJECT_LEN {
        return Err(ValidationError::InvalidField {
            field: "subject",
            reason: format!("must be at most {MAX_SUBJECT_LEN} characters"),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ValidationError::InvalidField {
            field: "subject",
            reason: "must not contain control characters".to_owned(),
        });
    }
    Ok(Some(trimmed))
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
        let mut spec_a = RuleSpec::simple(
            "openai-rpm",
            QuotaAlgorithm::TokenBucket {
                capacity: 100,
                refill_tokens: 10,
                refill_interval_ms: 1_000,
            },
        );
        spec_a.failure_mode = Some(FailureMode::FailClosed);
        spec_a.description = Some("OpenAI RPM".to_owned());

        let spec_a_copy = spec_a.clone();
        let spec_b = RuleSpec {
            algorithm: QuotaAlgorithm::TokenBucket {
                capacity: 120,
                refill_tokens: 10,
                refill_interval_ms: 1_000,
            },
            ..spec_a.clone()
        };
        let spec_shadow = RuleSpec {
            shadow_mode: true,
            ..spec_a.clone()
        };

        assert_eq!(spec_a.spec_hash(), spec_a_copy.spec_hash());
        assert_eq!(spec_a.spec_hash().len(), 64);
        assert_ne!(spec_a.spec_hash(), spec_b.spec_hash());
        assert_ne!(spec_a.spec_hash(), spec_shadow.spec_hash());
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
        assert!(validate_lease_id("lse_r_0123abcd").is_ok());
        assert!(validate_lease_id("bad/lease").is_err());
    }
}
