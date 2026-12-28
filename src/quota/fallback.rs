use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;

use crate::quota::model::{QuotaAlgorithm, RuleRecord, sha256_hex};
use crate::quota::redis_eval::BackendEvalOutcome;

#[derive(Debug)]
enum BucketState {
    TokenBucket {
        tokens_scaled: u128,
        last_ts_ms: u64,
    },
    SlidingWindow {
        entries: VecDeque<(u64, u64)>,
    },
}

#[derive(Debug)]
struct BucketEntry {
    state: BucketState,
    last_access_seq: u64,
}

#[derive(Debug)]
struct LimiterInner {
    entries: HashMap<String, BucketEntry>,
    lru: BTreeMap<u64, String>,
    next_seq: u64,
    evictions: u64,
}

/// Bounded in-memory fallback limiter with LRU eviction used for degraded `fail_open` evaluation.
pub struct BoundedMemoryLimiter {
    max_entries: usize,
    capacity_ratio_pct: u8,
    inner: Mutex<LimiterInner>,
}

impl BoundedMemoryLimiter {
    pub fn new(max_entries: usize, capacity_ratio_pct: u8) -> Self {
        Self {
            max_entries: max_entries.max(1),
            capacity_ratio_pct: capacity_ratio_pct.clamp(1, 100),
            inner: Mutex::new(LimiterInner {
                entries: HashMap::new(),
                lru: BTreeMap::new(),
                next_seq: 0,
                evictions: 0,
            }),
        }
    }

    pub fn len(&self) -> usize {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn evictions(&self) -> u64 {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.evictions
    }

    pub fn evaluate(
        &self,
        rule: &RuleRecord,
        subject: &str,
        cost: u64,
        now_ms: u64,
    ) -> BackendEvalOutcome {
        let subject_hash = sha256_hex(subject.as_bytes());
        let spec_tag = &rule.spec_hash[..12.min(rule.spec_hash.len())];
        let key = format!("{}:{spec_tag}:{}", rule.id, &subject_hash[..24]);

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;

        let already_present = guard.entries.contains_key(&key);
        if !already_present {
            while guard.entries.len() >= self.max_entries {
                if let Some((_, oldest_key)) = guard.lru.pop_first() {
                    guard.entries.remove(&oldest_key);
                    guard.evictions = guard.evictions.saturating_add(1);
                } else {
                    break;
                }
            }
        } else if let Some(existing) = guard.entries.get(&key) {
            let old_seq = existing.last_access_seq;
            guard.lru.remove(&old_seq);
        }

        let ratio = self.capacity_ratio_pct;
        let outcome = match rule.algorithm {
            QuotaAlgorithm::TokenBucket {
                capacity,
                refill_tokens,
                refill_interval_ms,
            } => {
                let eff_capacity = scale_value(capacity, ratio);
                let eff_refill = scale_value(refill_tokens, ratio);
                let entry = guard
                    .entries
                    .entry(key.clone())
                    .or_insert_with(|| BucketEntry {
                        state: BucketState::TokenBucket {
                            tokens_scaled: u128::from(eff_capacity)
                                * u128::from(refill_interval_ms),
                            last_ts_ms: now_ms,
                        },
                        last_access_seq: seq,
                    });
                entry.last_access_seq = seq;

                if !matches!(entry.state, BucketState::TokenBucket { .. }) {
                    entry.state = BucketState::TokenBucket {
                        tokens_scaled: u128::from(eff_capacity) * u128::from(refill_interval_ms),
                        last_ts_ms: now_ms,
                    };
                }

                let BucketState::TokenBucket {
                    tokens_scaled,
                    last_ts_ms,
                } = &mut entry.state
                else {
                    unreachable!("state was ensured to be TokenBucket");
                };

                eval_token_bucket(
                    tokens_scaled,
                    last_ts_ms,
                    eff_capacity,
                    eff_refill,
                    refill_interval_ms,
                    cost,
                    now_ms,
                )
            }
            QuotaAlgorithm::SlidingWindow { limit, window_ms } => {
                let eff_limit = scale_value(limit, ratio);
                let entry = guard
                    .entries
                    .entry(key.clone())
                    .or_insert_with(|| BucketEntry {
                        state: BucketState::SlidingWindow {
                            entries: VecDeque::new(),
                        },
                        last_access_seq: seq,
                    });
                entry.last_access_seq = seq;

                if !matches!(entry.state, BucketState::SlidingWindow { .. }) {
                    entry.state = BucketState::SlidingWindow {
                        entries: VecDeque::new(),
                    };
                }

                let BucketState::SlidingWindow { entries } = &mut entry.state else {
                    unreachable!("state was ensured to be SlidingWindow");
                };

                eval_sliding_window(entries, eff_limit, window_ms, cost, now_ms)
            }
        };

        guard.lru.insert(seq, key);
        outcome
    }
}

fn scale_value(value: u64, ratio_pct: u8) -> u64 {
    let scaled = (u128::from(value) * u128::from(ratio_pct)) / 100;
    u64::try_from(scaled.max(1)).unwrap_or(u64::MAX)
}

fn eval_token_bucket(
    tokens_scaled: &mut u128,
    last_ts_ms: &mut u64,
    capacity: u64,
    refill_tokens: u64,
    refill_interval_ms: u64,
    cost: u64,
    now_ms: u64,
) -> BackendEvalOutcome {
    let interval = u128::from(refill_interval_ms);
    let refill = u128::from(refill_tokens);
    let max_scaled = u128::from(capacity) * interval;
    let cost_scaled = u128::from(cost) * interval;
    let full_refill_ms = max_scaled.div_ceil(refill);

    let elapsed_ms = u128::from(now_ms.saturating_sub(*last_ts_ms));
    if elapsed_ms >= full_refill_ms {
        *tokens_scaled = max_scaled;
        *last_ts_ms = now_ms;
    } else if elapsed_ms > 0 {
        let added = elapsed_ms.saturating_mul(refill);
        *tokens_scaled = (*tokens_scaled).saturating_add(added).min(max_scaled);
        *last_ts_ms = now_ms;
    }

    let (allowed, retry_after_ms) = if cost > capacity {
        let retry = cost_scaled.div_ceil(refill);
        (false, u64::try_from(retry).unwrap_or(u64::MAX))
    } else if *tokens_scaled >= cost_scaled {
        *tokens_scaled -= cost_scaled;
        (true, 0)
    } else {
        let deficit = cost_scaled - *tokens_scaled;
        let retry = deficit.div_ceil(refill);
        (false, u64::try_from(retry).unwrap_or(u64::MAX))
    };

    let remaining = u64::try_from(*tokens_scaled / interval).unwrap_or(u64::MAX);
    let deficit_to_full = max_scaled.saturating_sub(*tokens_scaled);
    let reset_after_ms = if deficit_to_full > 0 {
        u64::try_from(deficit_to_full.div_ceil(refill)).unwrap_or(u64::MAX)
    } else {
        0
    };

    BackendEvalOutcome {
        allowed,
        limit: capacity,
        remaining,
        retry_after_ms,
        reset_after_ms,
        now_ms,
    }
}

fn eval_sliding_window(
    entries: &mut VecDeque<(u64, u64)>,
    limit: u64,
    window_ms: u64,
    cost: u64,
    now_ms: u64,
) -> BackendEvalOutcome {
    let cutoff = now_ms.saturating_sub(window_ms);
    while let Some(&(ts, _)) = entries.front() {
        if ts <= cutoff {
            entries.pop_front();
        } else {
            break;
        }
    }

    let mut used: u64 = entries.iter().map(|&(_, c)| c).sum();
    let (allowed, retry_after_ms) = if cost > limit {
        (false, window_ms)
    } else if used.saturating_add(cost) <= limit {
        entries.push_back((now_ms, cost));
        used = used.saturating_add(cost);
        (true, 0)
    } else {
        let needed = used.saturating_add(cost).saturating_sub(limit);
        let mut freed: u64 = 0;
        let mut retry = window_ms;
        for &(ts, entry_cost) in entries.iter() {
            freed = freed.saturating_add(entry_cost);
            if freed >= needed {
                retry = ts.saturating_add(window_ms).saturating_sub(now_ms).max(1);
                break;
            }
        }
        (false, retry)
    };

    let remaining = limit.saturating_sub(used);
    let reset_after_ms = entries.front().map_or(0, |&(oldest_ts, _)| {
        oldest_ts.saturating_add(window_ms).saturating_sub(now_ms)
    });

    BackendEvalOutcome {
        allowed,
        limit,
        remaining,
        retry_after_ms,
        reset_after_ms,
        now_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FailureMode;
    use crate::quota::model::RuleSpec;

    fn make_rule(id: &str, algorithm: QuotaAlgorithm) -> RuleRecord {
        let spec = RuleSpec {
            id: id.to_owned(),
            algorithm,
            failure_mode: Some(FailureMode::FailOpen),
            description: None,
        };
        RuleRecord::from_spec(spec, FailureMode::FailClosed, 0)
    }

    #[test]
    fn token_bucket_refills_and_computes_exact_retry_after() {
        let limiter = BoundedMemoryLimiter::new(100, 100);
        let rule = make_rule(
            "tb-rule",
            QuotaAlgorithm::TokenBucket {
                capacity: 2,
                refill_tokens: 1,
                refill_interval_ms: 1_000,
            },
        );

        let r1 = limiter.evaluate(&rule, "tenant-a", 1, 10_000);
        assert!(r1.allowed);
        assert_eq!(r1.remaining, 1);

        let r2 = limiter.evaluate(&rule, "tenant-a", 1, 10_000);
        assert!(r2.allowed);
        assert_eq!(r2.remaining, 0);

        let r3 = limiter.evaluate(&rule, "tenant-a", 1, 10_000);
        assert!(!r3.allowed);
        assert_eq!(r3.retry_after_ms, 1_000);

        let r4 = limiter.evaluate(&rule, "tenant-a", 1, 10_600);
        assert!(!r4.allowed);
        assert_eq!(r4.retry_after_ms, 400);

        let r5 = limiter.evaluate(&rule, "tenant-a", 1, 11_000);
        assert!(r5.allowed);
        assert_eq!(r5.remaining, 0);
    }

    #[test]
    fn sliding_window_tracks_weighted_cost_and_expiry() {
        let limiter = BoundedMemoryLimiter::new(100, 100);
        let rule = make_rule(
            "sw-rule",
            QuotaAlgorithm::SlidingWindow {
                limit: 5,
                window_ms: 1_000,
            },
        );

        let r1 = limiter.evaluate(&rule, "tenant-b", 3, 2_000);
        assert!(r1.allowed);
        assert_eq!(r1.remaining, 2);

        let r2 = limiter.evaluate(&rule, "tenant-b", 2, 2_400);
        assert!(r2.allowed);
        assert_eq!(r2.remaining, 0);

        // Needs 2 units freed; oldest entry (cost 3 at 2_000) frees at 3_000 => retry 500ms at t=2_500.
        let r3 = limiter.evaluate(&rule, "tenant-b", 2, 2_500);
        assert!(!r3.allowed);
        assert_eq!(r3.retry_after_ms, 500);

        // At t=3_000, entry from 2_000 expires, freeing 3 units -> cost 2 succeeds!
        let r4 = limiter.evaluate(&rule, "tenant-b", 2, 3_000);
        assert!(r4.allowed);
        assert_eq!(r4.remaining, 1);
    }

    #[test]
    fn enforces_strict_lru_cardinality_bound_and_capacity_ratio() {
        let limiter = BoundedMemoryLimiter::new(3, 50);
        let rule = make_rule(
            "bounded-rule",
            QuotaAlgorithm::TokenBucket {
                capacity: 10,
                refill_tokens: 4,
                refill_interval_ms: 1_000,
            },
        );

        for i in 0..20 {
            let outcome = limiter.evaluate(&rule, &format!("subject-{i}"), 1, 1_000);
            assert!(outcome.allowed);
            assert_eq!(outcome.limit, 5); // 50% of 10
            assert!(limiter.len() <= 3);
        }

        assert_eq!(limiter.len(), 3);
        assert_eq!(limiter.evictions(), 17);
    }
}
