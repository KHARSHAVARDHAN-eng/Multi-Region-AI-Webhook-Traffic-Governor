use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use thiserror::Error;

use crate::config::FailureMode;
use crate::quota::model::{RuleRecord, RuleSpec};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RuleStoreError {
    #[error(
        "rule '{rule_id}' already exists with conflicting spec_hash (existing={existing_spec_hash}, incoming={incoming_spec_hash})"
    )]
    SpecHashConflict {
        rule_id: String,
        existing_spec_hash: String,
        incoming_spec_hash: String,
        expected_spec_hash: Option<String>,
    },
    #[error(
        "rule '{rule_id}' does not exist, cannot satisfy expected_spec_hash '{expected_spec_hash}'"
    )]
    MissingExpectedRule {
        rule_id: String,
        expected_spec_hash: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpsertOutcome {
    Created(RuleRecord),
    IdempotentReplay(RuleRecord),
    Updated(RuleRecord),
}

impl UpsertOutcome {
    pub fn record(&self) -> &RuleRecord {
        match self {
            Self::Created(r) | Self::IdempotentReplay(r) | Self::Updated(r) => r,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuleStore {
    default_failure_mode: FailureMode,
    rules: Arc<RwLock<BTreeMap<String, RuleRecord>>>,
}

impl RuleStore {
    pub fn new(default_failure_mode: FailureMode) -> Self {
        Self {
            default_failure_mode,
            rules: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub fn default_failure_mode(&self) -> FailureMode {
        self.default_failure_mode
    }

    pub fn get(&self, id: &str) -> Option<RuleRecord> {
        let guard = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(id).cloned()
    }

    pub fn list(&self) -> Vec<RuleRecord> {
        let guard = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.values().cloned().collect()
    }

    pub fn upsert(
        &self,
        spec: RuleSpec,
        expected_spec_hash: Option<&str>,
        now_ms: u64,
    ) -> Result<UpsertOutcome, RuleStoreError> {
        let incoming_hash = spec.spec_hash();
        let mut guard = self
            .rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(existing) = guard.get(&spec.id) {
            if existing.spec_hash == incoming_hash {
                if let Some(expected) = expected_spec_hash
                    && expected != existing.spec_hash
                {
                    return Err(RuleStoreError::SpecHashConflict {
                        rule_id: spec.id,
                        existing_spec_hash: existing.spec_hash.clone(),
                        incoming_spec_hash: incoming_hash,
                        expected_spec_hash: Some(expected.to_owned()),
                    });
                }
                return Ok(UpsertOutcome::IdempotentReplay(existing.clone()));
            }

            // Different spec hash: require explicit matching expected_spec_hash for CAS update.
            match expected_spec_hash {
                Some(expected) if expected == existing.spec_hash => {
                    let updated = RuleRecord {
                        id: spec.id.clone(),
                        spec_hash: incoming_hash,
                        version: existing.version.saturating_add(1),
                        algorithm: spec.algorithm,
                        failure_mode: spec.failure_mode,
                        effective_failure_mode: spec
                            .effective_failure_mode(self.default_failure_mode),
                        description: spec.description,
                        dimensions: spec.dimensions,
                        key_strategy: spec.key_strategy,
                        cost_weights: spec.cost_weights,
                        shadow_mode: spec.shadow_mode,
                        max_concurrency: spec.max_concurrency,
                        default_lease_ttl_ms: spec.default_lease_ttl_ms,
                        created_at_ms: existing.created_at_ms,
                        updated_at_ms: now_ms,
                    };
                    guard.insert(spec.id, updated.clone());
                    Ok(UpsertOutcome::Updated(updated))
                }
                other => Err(RuleStoreError::SpecHashConflict {
                    rule_id: spec.id,
                    existing_spec_hash: existing.spec_hash.clone(),
                    incoming_spec_hash: incoming_hash,
                    expected_spec_hash: other.map(str::to_owned),
                }),
            }
        } else {
            if let Some(expected) = expected_spec_hash {
                return Err(RuleStoreError::MissingExpectedRule {
                    rule_id: spec.id,
                    expected_spec_hash: expected.to_owned(),
                });
            }

            let created = RuleRecord::from_spec(spec, self.default_failure_mode, now_ms);
            guard.insert(created.id.clone(), created.clone());
            Ok(UpsertOutcome::Created(created))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quota::model::QuotaAlgorithm;

    fn sample_spec(capacity: u64) -> RuleSpec {
        let mut spec = RuleSpec::simple(
            "webhooks-global",
            QuotaAlgorithm::TokenBucket {
                capacity,
                refill_tokens: 10,
                refill_interval_ms: 1_000,
            },
        );
        spec.description = Some("Webhook limiter".to_owned());
        spec
    }

    #[test]
    fn supports_create_idempotent_replay_conflict_and_cas_update() {
        let store = RuleStore::new(FailureMode::FailClosed);

        let created = store
            .upsert(sample_spec(100), None, 1_000)
            .expect("first create should succeed");
        let UpsertOutcome::Created(first) = created else {
            panic!("expected Created");
        };
        assert_eq!(first.version, 1);
        assert_eq!(first.effective_failure_mode, FailureMode::FailClosed);

        // Identical spec replays idempotently without bumping version.
        let replay = store
            .upsert(sample_spec(100), None, 2_000)
            .expect("identical replay should succeed");
        assert!(matches!(replay, UpsertOutcome::IdempotentReplay(_)));
        assert_eq!(replay.record().version, 1);

        // Conflicting spec without expected_spec_hash returns conflict.
        let conflict = store
            .upsert(sample_spec(200), None, 3_000)
            .expect_err("conflicting spec must fail with conflict");
        assert!(matches!(conflict, RuleStoreError::SpecHashConflict { .. }));

        // Conflicting spec with stale expected_spec_hash also fails.
        let stale = store
            .upsert(sample_spec(200), Some("stale-hash"), 3_000)
            .expect_err("stale hash must fail");
        assert!(matches!(stale, RuleStoreError::SpecHashConflict { .. }));

        // Conflicting spec with matching expected_spec_hash performs CAS update.
        let updated = store
            .upsert(sample_spec(200), Some(&first.spec_hash), 4_000)
            .expect("matching expected_spec_hash should update");
        let UpsertOutcome::Updated(second) = updated else {
            panic!("expected Updated");
        };
        assert_eq!(second.version, 2);
        assert_ne!(second.spec_hash, first.spec_hash);
        assert_eq!(second.created_at_ms, 1_000);
        assert_eq!(second.updated_at_ms, 4_000);
    }
}
