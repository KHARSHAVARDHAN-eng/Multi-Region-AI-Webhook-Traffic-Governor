use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::config::{FailureMode, QuotaConfig};
use crate::quota::fallback::BoundedMemoryLimiter;
use crate::quota::model::{
    DecisionSource, EvaluateDecision, EvaluateRequest, ListRulesResponse, RuleRecord,
    UpsertRuleRequest, UpsertRuleResponse, ValidationError, validate_rule_id,
};
use crate::quota::redis_eval::QuotaBackend;
use crate::quota::store::{RuleStore, RuleStoreError, UpsertOutcome};

pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QuotaError {
    #[error(transparent)]
    Validation(#[from] ValidationError),
    #[error(transparent)]
    Conflict(#[from] RuleStoreError),
    #[error("rule '{0}' not found")]
    RuleNotFound(String),
}

#[derive(Clone)]
pub struct QuotaEngine {
    rules: RuleStore,
    backend: Arc<dyn QuotaBackend>,
    fallback: Arc<BoundedMemoryLimiter>,
    clock: Arc<dyn Clock>,
    default_failure_mode: FailureMode,
}

impl QuotaEngine {
    pub fn new(config: &QuotaConfig, backend: Arc<dyn QuotaBackend>) -> Self {
        Self::with_clock(config, backend, Arc::new(SystemClock))
    }

    pub fn with_clock(
        config: &QuotaConfig,
        backend: Arc<dyn QuotaBackend>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            rules: RuleStore::new(config.default_failure_mode),
            backend,
            fallback: Arc::new(BoundedMemoryLimiter::new(
                config.fallback_max_entries,
                config.fallback_capacity_ratio_pct,
            )),
            clock,
            default_failure_mode: config.default_failure_mode,
        }
    }

    pub fn upsert_rule(
        &self,
        request: UpsertRuleRequest,
    ) -> Result<UpsertRuleResponse, QuotaError> {
        let (spec, expected_hash) = request.into_spec_and_expected_hash()?;
        let now_ms = self.clock.now_ms();

        let outcome = self.rules.upsert(spec, expected_hash.as_deref(), now_ms)?;

        let (rule, created, idempotent_replay) = match outcome {
            UpsertOutcome::Created(r) => (r, true, false),
            UpsertOutcome::IdempotentReplay(r) => (r, false, true),
            UpsertOutcome::Updated(r) => (r, false, false),
        };

        Ok(UpsertRuleResponse {
            rule,
            created,
            idempotent_replay,
        })
    }

    pub fn list_rules(&self) -> ListRulesResponse {
        let rules = self.rules.list();
        let count = rules.len();
        ListRulesResponse {
            rules,
            count,
            default_failure_mode: self.default_failure_mode,
        }
    }

    pub fn get_rule(&self, id: &str) -> Result<RuleRecord, QuotaError> {
        let trimmed = id.trim();
        validate_rule_id(trimmed)?;
        self.rules
            .get(trimmed)
            .ok_or_else(|| QuotaError::RuleNotFound(trimmed.to_owned()))
    }

    pub async fn evaluate(&self, request: EvaluateRequest) -> Result<EvaluateDecision, QuotaError> {
        let req = request.normalized_and_validated()?;
        let rule = self
            .rules
            .get(&req.rule_id)
            .ok_or_else(|| QuotaError::RuleNotFound(req.rule_id.clone()))?;

        let effective_failure_mode = rule.effective_failure_mode;

        match self.backend.evaluate(&rule, &req.subject, req.cost).await {
            Ok(outcome) => {
                let reset_at_unix_secs = outcome
                    .now_ms
                    .saturating_add(outcome.reset_after_ms)
                    .div_ceil(1_000);
                let reason = if outcome.allowed {
                    None
                } else if req.cost > outcome.limit {
                    Some("requested cost exceeds rule limit".to_owned())
                } else {
                    Some("quota exhausted".to_owned())
                };

                Ok(EvaluateDecision {
                    allowed: outcome.allowed,
                    rule_id: rule.id,
                    subject: req.subject,
                    cost: req.cost,
                    limit: outcome.limit,
                    remaining: outcome.remaining,
                    reset_after_ms: outcome.reset_after_ms,
                    reset_at_unix_secs,
                    retry_after_ms: outcome.retry_after_ms,
                    degraded: false,
                    source: DecisionSource::Redis,
                    failure_mode: effective_failure_mode,
                    algorithm: rule.algorithm.kind_name().to_owned(),
                    reason,
                })
            }
            Err(err) => Ok(self.evaluate_degraded(rule, req.subject, req.cost, &err)),
        }
    }

    fn evaluate_degraded(
        &self,
        rule: RuleRecord,
        subject: String,
        cost: u64,
        err: &crate::quota::redis_eval::QuotaBackendError,
    ) -> EvaluateDecision {
        let effective_failure_mode = rule.effective_failure_mode;
        let now_ms = self.clock.now_ms();
        tracing::warn!(
            rule_id = %rule.id,
            subject = %subject,
            failure_mode = %effective_failure_mode,
            error = %err,
            "Redis quota evaluation failed; applying configured failure mode"
        );

        match effective_failure_mode {
            FailureMode::FailOpen => {
                let fb = self.fallback.evaluate(&rule, &subject, cost, now_ms);
                let reset_at_unix_secs = now_ms.saturating_add(fb.reset_after_ms).div_ceil(1_000);
                let reason = if fb.allowed {
                    Some(format!(
                        "redis unavailable ({err}); allowed by bounded local fallback"
                    ))
                } else {
                    Some(format!(
                        "redis unavailable ({err}); bounded local fallback quota exhausted"
                    ))
                };

                EvaluateDecision {
                    allowed: fb.allowed,
                    rule_id: rule.id,
                    subject,
                    cost,
                    limit: fb.limit,
                    remaining: fb.remaining,
                    reset_after_ms: fb.reset_after_ms,
                    reset_at_unix_secs,
                    retry_after_ms: fb.retry_after_ms,
                    degraded: true,
                    source: DecisionSource::MemoryFallback,
                    failure_mode: effective_failure_mode,
                    algorithm: rule.algorithm.kind_name().to_owned(),
                    reason,
                }
            }
            FailureMode::FailClosed => {
                let retry_after_ms = 1_000;
                let reset_at_unix_secs = now_ms.saturating_add(retry_after_ms).div_ceil(1_000);
                let rule_limit = rule.limit();
                let algorithm = rule.algorithm.kind_name().to_owned();

                EvaluateDecision {
                    allowed: false,
                    rule_id: rule.id,
                    subject,
                    cost,
                    limit: rule_limit,
                    remaining: 0,
                    reset_after_ms: retry_after_ms,
                    reset_at_unix_secs,
                    retry_after_ms,
                    degraded: true,
                    source: DecisionSource::FailClosed,
                    failure_mode: effective_failure_mode,
                    algorithm,
                    reason: Some(format!(
                        "redis unavailable ({err}); fail_closed policy enforced"
                    )),
                }
            }
        }
    }
}
