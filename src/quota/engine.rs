use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::audit::{AuditEmitter, AuditEventDraft, AuditEventKind};
use crate::config::{FailureMode, QuotaConfig};
use crate::metrics::MetricsRegistry;
use crate::quota::dimensions::{MatchedWeight, RequestDimensions, resolve_subject_key};
use crate::quota::fallback::{BoundedMemoryLeaseManager, BoundedMemoryLimiter};
use crate::quota::model::{
    AcquireLeaseRequest, DEFAULT_LEASE_TTL_MS, DecisionSource, EvaluateDecision, EvaluateRequest,
    LeaseDecision, ListRulesResponse, ReleaseLeaseResponse, RuleRecord, UpsertRuleRequest,
    UpsertRuleResponse, ValidationError, sha256_hex, validate_lease_id, validate_rule_id,
};
use crate::quota::redis_eval::{
    BackendEvalOutcome, BackendLeaseOutcome, LeaseAcquireParams, LeaseBackend, QuotaBackend,
    QuotaBackendError, UnavailableLeaseBackend,
};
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
    #[error("lease '{0}' not found or already expired")]
    LeaseNotFound(String),
    #[error("quota backend unavailable: {0}")]
    BackendUnavailable(String),
}

#[derive(Clone)]
pub struct QuotaEngine {
    rules: RuleStore,
    backend: Arc<dyn QuotaBackend>,
    lease_backend: Arc<dyn LeaseBackend>,
    fallback: Arc<BoundedMemoryLimiter>,
    lease_fallback: Arc<BoundedMemoryLeaseManager>,
    clock: Arc<dyn Clock>,
    default_failure_mode: FailureMode,
    lease_seq: Arc<AtomicU64>,
    degraded_mode: Arc<AtomicBool>,
    audit: Option<AuditEmitter>,
    metrics: Option<MetricsRegistry>,
}

struct EvalContext {
    rule: RuleRecord,
    subject: String,
    base_cost: u64,
    effective_cost: u64,
    matched_weights: Vec<MatchedWeight>,
    dimensions: Option<RequestDimensions>,
    is_shadow: bool,
    is_dry_run: bool,
}

struct LeaseContext {
    rule: RuleRecord,
    subject: String,
    base_cost: u64,
    effective_cost: u64,
    max_concurrency: u64,
    ttl_ms: u64,
    owner: Option<String>,
    matched_weights: Vec<MatchedWeight>,
    dimensions: Option<RequestDimensions>,
    is_shadow: bool,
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
        let lease_backend: Arc<dyn LeaseBackend> =
            Arc::new(UnavailableLeaseBackend::new("lease backend not configured"));
        Self::with_backends(config, backend, lease_backend, clock)
    }

    pub fn with_backends(
        config: &QuotaConfig,
        backend: Arc<dyn QuotaBackend>,
        lease_backend: Arc<dyn LeaseBackend>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            rules: RuleStore::new(config.default_failure_mode),
            backend,
            lease_backend,
            fallback: Arc::new(BoundedMemoryLimiter::new(
                config.fallback_max_entries,
                config.fallback_capacity_ratio_pct,
            )),
            lease_fallback: Arc::new(BoundedMemoryLeaseManager::new(
                config.fallback_max_entries,
                config.fallback_capacity_ratio_pct,
            )),
            clock,
            default_failure_mode: config.default_failure_mode,
            lease_seq: Arc::new(AtomicU64::new(0)),
            degraded_mode: Arc::new(AtomicBool::new(false)),
            audit: None,
            metrics: None,
        }
    }

    #[must_use]
    pub fn with_audit(mut self, audit: AuditEmitter) -> Self {
        self.audit = Some(audit);
        self
    }

    #[must_use]
    pub fn with_metrics(mut self, metrics: MetricsRegistry) -> Self {
        self.metrics = Some(metrics);
        self
    }

    fn emit_audit(&self, draft: AuditEventDraft) {
        if let Some(ref emitter) = self.audit {
            emitter.emit(draft);
        }
    }

    fn mark_healthy(&self, context: &str) {
        if self.degraded_mode.swap(false, Ordering::AcqRel) {
            self.emit_audit(AuditEventDraft {
                kind: AuditEventKind::DegradedModeRecovered,
                rule_id: None,
                subject: None,
                lease_id: None,
                source: Some(DecisionSource::Redis),
                detail: format!("redis backend recovered during {context}"),
            });
        }
    }

    fn mark_degraded(&self, rule_id: &str, subject: &str, source: DecisionSource, detail: String) {
        if !self.degraded_mode.swap(true, Ordering::AcqRel) {
            self.emit_audit(AuditEventDraft {
                kind: AuditEventKind::DegradedModeEntered,
                rule_id: Some(rule_id.to_owned()),
                subject: Some(subject.to_owned()),
                lease_id: None,
                source: Some(source),
                detail,
            });
        }
    }

    pub fn upsert_rule(
        &self,
        request: UpsertRuleRequest,
    ) -> Result<UpsertRuleResponse, QuotaError> {
        let (spec, expected_hash) = request.into_spec_and_expected_hash()?;
        let now_ms = self.clock.now_ms();

        let outcome = match self.rules.upsert(spec, expected_hash.as_deref(), now_ms) {
            Ok(out) => out,
            Err(err) => {
                let rule_id = match &err {
                    RuleStoreError::SpecHashConflict { rule_id, .. }
                    | RuleStoreError::MissingExpectedRule { rule_id, .. } => rule_id.clone(),
                };
                self.emit_audit(AuditEventDraft {
                    kind: AuditEventKind::RuleConflict,
                    rule_id: Some(rule_id),
                    subject: None,
                    lease_id: None,
                    source: None,
                    detail: err.to_string(),
                });
                return Err(QuotaError::Conflict(err));
            }
        };

        let (rule, created, idempotent_replay) = match outcome {
            UpsertOutcome::Created(r) => {
                self.emit_audit(AuditEventDraft {
                    kind: AuditEventKind::RuleCreated,
                    rule_id: Some(r.id.clone()),
                    subject: None,
                    lease_id: None,
                    source: None,
                    detail: format!(
                        "created rule version={} spec_hash={}",
                        r.version, r.spec_hash
                    ),
                });
                (r, true, false)
            }
            UpsertOutcome::IdempotentReplay(r) => (r, false, true),
            UpsertOutcome::Updated(r) => {
                self.emit_audit(AuditEventDraft {
                    kind: AuditEventKind::RuleUpdated,
                    rule_id: Some(r.id.clone()),
                    subject: None,
                    lease_id: None,
                    source: None,
                    detail: format!(
                        "updated rule version={} spec_hash={}",
                        r.version, r.spec_hash
                    ),
                });
                (r, false, false)
            }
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

        let subject = resolve_subject_key(
            &rule.dimensions,
            rule.key_strategy,
            req.subject.as_deref(),
            req.dimensions.as_ref(),
        )?;
        let (effective_cost, matched_weights) = rule
            .cost_weights
            .compute_effective_cost(req.cost, req.dimensions.as_ref())?;

        let is_shadow = rule.shadow_mode || req.shadow || req.dry_run;
        let is_dry_run = req.dry_run || (req.shadow && !rule.shadow_mode);

        let ctx = EvalContext {
            rule,
            subject,
            base_cost: req.cost,
            effective_cost,
            matched_weights,
            dimensions: req.dimensions,
            is_shadow,
            is_dry_run,
        };

        let backend_result = if ctx.is_dry_run {
            self.backend
                .evaluate_dry_run(&ctx.rule, &ctx.subject, ctx.effective_cost)
                .await
        } else {
            self.backend
                .evaluate(&ctx.rule, &ctx.subject, ctx.effective_cost)
                .await
        };

        let decision = match backend_result {
            Ok(outcome) => {
                self.mark_healthy("quota_evaluate");
                build_redis_eval_decision(ctx, outcome)
            }
            Err(err) => self.evaluate_degraded(ctx, &err),
        };

        if let Some(ref m) = self.metrics {
            m.record_quota_decision(decision.would_allow, decision.shadow, decision.source);
        }

        if !decision.would_allow {
            let kind = if decision.shadow {
                AuditEventKind::QuotaShadowWouldDeny
            } else {
                AuditEventKind::QuotaDenied
            };
            self.emit_audit(AuditEventDraft {
                kind,
                rule_id: Some(decision.rule_id.clone()),
                subject: Some(decision.subject.clone()),
                lease_id: None,
                source: Some(decision.source),
                detail: decision
                    .reason
                    .clone()
                    .unwrap_or_else(|| "quota denied".to_owned()),
            });
        }

        if decision.shadow {
            tracing::info!(
                shadow = true,
                would_allow = decision.would_allow,
                rule_id = %decision.rule_id,
                subject = %decision.subject,
                cost = decision.cost,
                remaining = decision.remaining,
                source = %decision.source,
                "Shadow/dry-run quota evaluation recorded"
            );
        }

        Ok(decision)
    }

    pub async fn acquire_lease(
        &self,
        request: AcquireLeaseRequest,
    ) -> Result<LeaseDecision, QuotaError> {
        let req = request.normalized_and_validated()?;
        let rule = self
            .rules
            .get(&req.rule_id)
            .ok_or_else(|| QuotaError::RuleNotFound(req.rule_id.clone()))?;

        let subject = resolve_subject_key(
            &rule.dimensions,
            rule.key_strategy,
            req.subject.as_deref(),
            req.dimensions.as_ref(),
        )?;
        let (effective_cost, matched_weights) = rule
            .cost_weights
            .compute_effective_cost(req.cost, req.dimensions.as_ref())?;

        let max_concurrency = rule
            .max_concurrency
            .or(req.max_concurrency)
            .ok_or_else(|| ValidationError::InvalidField {
                field: "max_concurrency",
                reason: "must be configured on rule or provided in acquire request".to_owned(),
            })?;
        let ttl_ms = req
            .ttl_ms
            .or(rule.default_lease_ttl_ms)
            .unwrap_or(DEFAULT_LEASE_TTL_MS);
        let is_shadow = rule.shadow_mode || req.shadow || req.dry_run;

        let ctx = LeaseContext {
            rule,
            subject,
            base_cost: req.cost,
            effective_cost,
            max_concurrency,
            ttl_ms,
            owner: req.owner,
            matched_weights,
            dimensions: req.dimensions,
            is_shadow,
        };

        let redis_lease_id = self.next_lease_id("lse_r", &ctx.rule.id, &ctx.subject);
        let params = LeaseAcquireParams {
            rule: &ctx.rule,
            subject: &ctx.subject,
            lease_id: &redis_lease_id,
            max_concurrency: ctx.max_concurrency,
            cost: ctx.effective_cost,
            ttl_ms: ctx.ttl_ms,
            dry_run: ctx.is_shadow,
        };

        let decision = match self.lease_backend.acquire(params).await {
            Ok(outcome) => {
                self.mark_healthy("lease_acquire");
                build_lease_decision(
                    ctx,
                    outcome,
                    redis_lease_id,
                    DecisionSource::Redis,
                    false,
                    None,
                )
            }
            Err(err) => self.acquire_lease_degraded(ctx, &err),
        };

        if let Some(ref m) = self.metrics {
            m.record_lease_acquire(
                decision.would_acquire,
                decision.shadow,
                decision.source,
                decision.reclaimed_expired,
            );
        }

        self.record_lease_acquire_audit(&decision);

        Ok(decision)
    }

    fn record_lease_acquire_audit(&self, decision: &LeaseDecision) {
        if decision.would_acquire && !decision.shadow {
            self.emit_audit(AuditEventDraft {
                kind: AuditEventKind::LeaseAcquired,
                rule_id: Some(decision.rule_id.clone()),
                subject: Some(decision.subject.clone()),
                lease_id: decision.lease_id.clone(),
                source: Some(decision.source),
                detail: format!(
                    "acquired lease cost={} in_flight={}/{} ttl_ms={}",
                    decision.cost, decision.in_flight, decision.max_concurrency, decision.ttl_ms
                ),
            });
        } else if !decision.would_acquire {
            self.emit_audit(AuditEventDraft {
                kind: AuditEventKind::LeaseDenied,
                rule_id: Some(decision.rule_id.clone()),
                subject: Some(decision.subject.clone()),
                lease_id: None,
                source: Some(decision.source),
                detail: decision
                    .reason
                    .clone()
                    .unwrap_or_else(|| "lease denied".to_owned()),
            });
        }

        if decision.shadow {
            tracing::info!(
                shadow = true,
                would_acquire = decision.would_acquire,
                rule_id = %decision.rule_id,
                subject = %decision.subject,
                in_flight = decision.in_flight,
                max_concurrency = decision.max_concurrency,
                source = %decision.source,
                "Shadow/dry-run lease evaluation recorded"
            );
        }
    }

    pub async fn release_lease(&self, lease_id: &str) -> Result<ReleaseLeaseResponse, QuotaError> {
        let trimmed = lease_id.trim();
        validate_lease_id(trimmed)?;

        if trimmed.starts_with("lse_m_") {
            let now_ms = self.clock.now_ms();
            let outcome = self.lease_fallback.release(trimmed, now_ms);
            if !outcome.released {
                if let Some(ref m) = self.metrics {
                    m.record_lease_release(false, None);
                }
                return Err(QuotaError::LeaseNotFound(trimmed.to_owned()));
            }
            if let Some(ref m) = self.metrics {
                m.record_lease_release(true, Some(DecisionSource::MemoryFallback));
            }
            self.emit_audit(AuditEventDraft {
                kind: AuditEventKind::LeaseReleased,
                rule_id: None,
                subject: None,
                lease_id: Some(trimmed.to_owned()),
                source: Some(DecisionSource::MemoryFallback),
                detail: format!("released fallback lease; in_flight={}", outcome.in_flight),
            });
            return Ok(ReleaseLeaseResponse {
                lease_id: trimmed.to_owned(),
                released: true,
                in_flight: outcome.in_flight,
                source: DecisionSource::MemoryFallback,
            });
        }

        let outcome = self
            .lease_backend
            .release(trimmed)
            .await
            .map_err(|err| QuotaError::BackendUnavailable(err.to_string()))?;

        self.mark_healthy("lease_release");

        if !outcome.released {
            if let Some(ref m) = self.metrics {
                m.record_lease_release(false, None);
            }
            return Err(QuotaError::LeaseNotFound(trimmed.to_owned()));
        }

        if let Some(ref m) = self.metrics {
            m.record_lease_release(true, Some(DecisionSource::Redis));
        }

        self.emit_audit(AuditEventDraft {
            kind: AuditEventKind::LeaseReleased,
            rule_id: None,
            subject: None,
            lease_id: Some(trimmed.to_owned()),
            source: Some(DecisionSource::Redis),
            detail: format!("released redis lease; in_flight={}", outcome.in_flight),
        });

        Ok(ReleaseLeaseResponse {
            lease_id: trimmed.to_owned(),
            released: true,
            in_flight: outcome.in_flight,
            source: DecisionSource::Redis,
        })
    }

    fn evaluate_degraded(&self, ctx: EvalContext, err: &QuotaBackendError) -> EvaluateDecision {
        let effective_failure_mode = ctx.rule.effective_failure_mode;
        let now_ms = self.clock.now_ms();
        tracing::warn!(
            rule_id = %ctx.rule.id,
            subject = %ctx.subject,
            failure_mode = %effective_failure_mode,
            error = %err,
            "Redis quota evaluation failed; applying configured failure mode"
        );

        if let Some(ref m) = self.metrics {
            m.record_fallback_activation(false, effective_failure_mode);
        }

        match effective_failure_mode {
            FailureMode::FailOpen => {
                self.mark_degraded(
                    &ctx.rule.id,
                    &ctx.subject,
                    DecisionSource::MemoryFallback,
                    format!("entered degraded fail_open mode: {err}"),
                );
                let fb = self.fallback.evaluate_with_options(
                    &ctx.rule,
                    &ctx.subject,
                    ctx.effective_cost,
                    now_ms,
                    ctx.is_dry_run,
                );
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
                    allowed: ctx.is_shadow || fb.allowed,
                    would_allow: fb.allowed,
                    shadow: ctx.is_shadow,
                    enforced: !ctx.is_shadow,
                    rule_id: ctx.rule.id,
                    subject: ctx.subject,
                    base_cost: ctx.base_cost,
                    cost: ctx.effective_cost,
                    limit: fb.limit,
                    remaining: fb.remaining,
                    reset_after_ms: fb.reset_after_ms,
                    reset_at_unix_secs,
                    retry_after_ms: fb.retry_after_ms,
                    degraded: true,
                    source: DecisionSource::MemoryFallback,
                    failure_mode: effective_failure_mode,
                    algorithm: ctx.rule.algorithm.kind_name().to_owned(),
                    matched_weights: ctx.matched_weights,
                    dimensions: ctx.dimensions,
                    reason,
                }
            }
            FailureMode::FailClosed => {
                self.mark_degraded(
                    &ctx.rule.id,
                    &ctx.subject,
                    DecisionSource::FailClosed,
                    format!("entered degraded fail_closed mode: {err}"),
                );
                let retry_after_ms = match err {
                    QuotaBackendError::CircuitOpen { retry_after_ms } => (*retry_after_ms).max(1),
                    _ => 1_000,
                };
                let reset_at_unix_secs = now_ms.saturating_add(retry_after_ms).div_ceil(1_000);
                let rule_limit = ctx.rule.limit();
                let algorithm = ctx.rule.algorithm.kind_name().to_owned();

                EvaluateDecision {
                    allowed: ctx.is_shadow,
                    would_allow: false,
                    shadow: ctx.is_shadow,
                    enforced: !ctx.is_shadow,
                    rule_id: ctx.rule.id,
                    subject: ctx.subject,
                    base_cost: ctx.base_cost,
                    cost: ctx.effective_cost,
                    limit: rule_limit,
                    remaining: 0,
                    reset_after_ms: retry_after_ms,
                    reset_at_unix_secs,
                    retry_after_ms,
                    degraded: true,
                    source: DecisionSource::FailClosed,
                    failure_mode: effective_failure_mode,
                    algorithm,
                    matched_weights: ctx.matched_weights,
                    dimensions: ctx.dimensions,
                    reason: Some(format!(
                        "redis unavailable ({err}); fail_closed policy enforced"
                    )),
                }
            }
        }
    }

    fn acquire_lease_degraded(&self, ctx: LeaseContext, err: &QuotaBackendError) -> LeaseDecision {
        let failure_mode = ctx.rule.effective_failure_mode;
        let now_ms = self.clock.now_ms();
        tracing::warn!(
            rule_id = %ctx.rule.id,
            subject = %ctx.subject,
            failure_mode = %failure_mode,
            error = %err,
            "Redis lease acquire failed; applying configured failure mode"
        );

        if let Some(ref m) = self.metrics {
            m.record_fallback_activation(true, failure_mode);
        }

        match failure_mode {
            FailureMode::FailOpen => {
                self.mark_degraded(
                    &ctx.rule.id,
                    &ctx.subject,
                    DecisionSource::MemoryFallback,
                    format!("entered degraded fail_open lease mode: {err}"),
                );
                let fallback_id = self.next_lease_id("lse_m", &ctx.rule.id, &ctx.subject);
                let params = LeaseAcquireParams {
                    rule: &ctx.rule,
                    subject: &ctx.subject,
                    lease_id: &fallback_id,
                    max_concurrency: ctx.max_concurrency,
                    cost: ctx.effective_cost,
                    ttl_ms: ctx.ttl_ms,
                    dry_run: ctx.is_shadow,
                };
                let outcome = self.lease_fallback.acquire(&params, now_ms);
                let reason = if outcome.acquired {
                    format!("redis unavailable ({err}); lease granted by bounded local fallback")
                } else {
                    format!(
                        "redis unavailable ({err}); bounded local fallback concurrency exhausted"
                    )
                };
                build_lease_decision(
                    ctx,
                    outcome,
                    fallback_id,
                    DecisionSource::MemoryFallback,
                    true,
                    Some(reason),
                )
            }
            FailureMode::FailClosed => {
                self.mark_degraded(
                    &ctx.rule.id,
                    &ctx.subject,
                    DecisionSource::FailClosed,
                    format!("entered degraded fail_closed lease mode: {err}"),
                );
                let retry_after_ms = match err {
                    QuotaBackendError::CircuitOpen { retry_after_ms } => (*retry_after_ms).max(1),
                    _ => 1_000,
                };
                let outcome = BackendLeaseOutcome {
                    acquired: false,
                    max_concurrency: ctx.max_concurrency,
                    in_flight: 0,
                    remaining: 0,
                    expires_at_ms: 0,
                    retry_after_ms,
                    reclaimed_expired: 0,
                    now_ms,
                };
                build_lease_decision(
                    ctx,
                    outcome,
                    String::new(),
                    DecisionSource::FailClosed,
                    true,
                    Some(format!(
                        "redis unavailable ({err}); fail_closed lease policy enforced"
                    )),
                )
            }
        }
    }

    fn next_lease_id(&self, prefix: &str, rule_id: &str, subject: &str) -> String {
        let seq = self.lease_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let now_ms = self.clock.now_ms();
        let digest = sha256_hex(format!("{rule_id}:{subject}:{now_ms}:{seq}").as_bytes());
        format!("{prefix}_{seq}_{}", &digest[..12])
    }
}

fn build_redis_eval_decision(ctx: EvalContext, outcome: BackendEvalOutcome) -> EvaluateDecision {
    let reset_at_unix_secs = outcome
        .now_ms
        .saturating_add(outcome.reset_after_ms)
        .div_ceil(1_000);
    let reason = if outcome.allowed {
        None
    } else if ctx.effective_cost > outcome.limit {
        Some("requested cost exceeds rule limit".to_owned())
    } else if ctx.is_shadow {
        Some("quota exhausted (shadow/dry-run mode: not enforced)".to_owned())
    } else {
        Some("quota exhausted".to_owned())
    };

    EvaluateDecision {
        allowed: ctx.is_shadow || outcome.allowed,
        would_allow: outcome.allowed,
        shadow: ctx.is_shadow,
        enforced: !ctx.is_shadow,
        rule_id: ctx.rule.id,
        subject: ctx.subject,
        base_cost: ctx.base_cost,
        cost: ctx.effective_cost,
        limit: outcome.limit,
        remaining: outcome.remaining,
        reset_after_ms: outcome.reset_after_ms,
        reset_at_unix_secs,
        retry_after_ms: outcome.retry_after_ms,
        degraded: false,
        source: DecisionSource::Redis,
        failure_mode: ctx.rule.effective_failure_mode,
        algorithm: ctx.rule.algorithm.kind_name().to_owned(),
        matched_weights: ctx.matched_weights,
        dimensions: ctx.dimensions,
        reason,
    }
}

fn build_lease_decision(
    ctx: LeaseContext,
    outcome: BackendLeaseOutcome,
    lease_id: String,
    source: DecisionSource,
    degraded: bool,
    override_reason: Option<String>,
) -> LeaseDecision {
    let would_acquire = outcome.acquired;
    let acquired = ctx.is_shadow || would_acquire;
    let issued_id = if would_acquire && !ctx.is_shadow && !lease_id.is_empty() {
        Some(lease_id)
    } else {
        None
    };
    let expires_at_ms = if issued_id.is_some() && outcome.expires_at_ms > 0 {
        Some(outcome.expires_at_ms)
    } else {
        None
    };

    let reason = override_reason.or_else(|| {
        if would_acquire {
            None
        } else if ctx.effective_cost > outcome.max_concurrency {
            Some("requested lease cost exceeds max_concurrency".to_owned())
        } else if ctx.is_shadow {
            Some("concurrency limit exhausted (shadow/dry-run mode: not enforced)".to_owned())
        } else {
            Some("concurrency limit exhausted".to_owned())
        }
    });

    LeaseDecision {
        acquired,
        would_acquire,
        shadow: ctx.is_shadow,
        enforced: !ctx.is_shadow,
        lease_id: issued_id,
        rule_id: ctx.rule.id,
        subject: ctx.subject,
        base_cost: ctx.base_cost,
        cost: ctx.effective_cost,
        max_concurrency: outcome.max_concurrency,
        in_flight: outcome.in_flight,
        remaining: outcome.remaining,
        ttl_ms: ctx.ttl_ms,
        expires_at_ms,
        retry_after_ms: outcome.retry_after_ms,
        reclaimed_expired: outcome.reclaimed_expired,
        degraded,
        source,
        failure_mode: ctx.rule.effective_failure_mode,
        owner: ctx.owner,
        matched_weights: ctx.matched_weights,
        dimensions: ctx.dimensions,
        reason,
    }
}
