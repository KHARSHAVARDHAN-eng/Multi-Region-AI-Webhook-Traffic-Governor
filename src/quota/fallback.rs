use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;

use crate::quota::model::{QuotaAlgorithm, RuleRecord, sha256_hex};
use crate::quota::redis_eval::{
    BackendEvalOutcome, BackendLeaseOutcome, BackendReleaseOutcome, LeaseAcquireParams,
};

#[derive(Debug, Clone)]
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
        self.evaluate_with_options(rule, subject, cost, now_ms, false)
    }

    pub fn evaluate_with_options(
        &self,
        rule: &RuleRecord,
        subject: &str,
        cost: u64,
        now_ms: u64,
        dry_run: bool,
    ) -> BackendEvalOutcome {
        let key = bucket_key(rule, subject);
        let ratio = self.capacity_ratio_pct;

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if dry_run {
            let mut simulated = guard.entries.get(&key).map_or_else(
                || initial_bucket_state(rule.algorithm, ratio, now_ms),
                |entry| entry.state.clone(),
            );
            return eval_bucket_state(&mut simulated, rule.algorithm, ratio, cost, now_ms);
        }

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

        let entry = guard
            .entries
            .entry(key.clone())
            .or_insert_with(|| BucketEntry {
                state: initial_bucket_state(rule.algorithm, ratio, now_ms),
                last_access_seq: seq,
            });
        entry.last_access_seq = seq;

        let outcome = eval_bucket_state(&mut entry.state, rule.algorithm, ratio, cost, now_ms);
        guard.lru.insert(seq, key);
        outcome
    }
}

#[derive(Debug, Clone)]
struct ActiveLease {
    lease_id: String,
    expires_at_ms: u64,
    cost: u64,
}

#[derive(Debug)]
struct LeaseBucket {
    leases: Vec<ActiveLease>,
    last_access_seq: u64,
}

#[derive(Debug)]
struct LeaseManagerInner {
    buckets: HashMap<String, LeaseBucket>,
    lru: BTreeMap<u64, String>,
    lease_to_bucket: HashMap<String, String>,
    next_seq: u64,
}

/// Bounded in-memory concurrency lease manager used for degraded `fail_open` fallback.
pub struct BoundedMemoryLeaseManager {
    max_entries: usize,
    capacity_ratio_pct: u8,
    inner: Mutex<LeaseManagerInner>,
}

impl BoundedMemoryLeaseManager {
    pub fn new(max_entries: usize, capacity_ratio_pct: u8) -> Self {
        Self {
            max_entries: max_entries.max(1),
            capacity_ratio_pct: capacity_ratio_pct.clamp(1, 100),
            inner: Mutex::new(LeaseManagerInner {
                buckets: HashMap::new(),
                lru: BTreeMap::new(),
                lease_to_bucket: HashMap::new(),
                next_seq: 0,
            }),
        }
    }

    pub fn acquire(&self, params: &LeaseAcquireParams<'_>, now_ms: u64) -> BackendLeaseOutcome {
        let key = bucket_key(params.rule, params.subject);
        let eff_max = scale_value(params.max_concurrency, self.capacity_ratio_pct);

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if params.dry_run {
            let active: Vec<ActiveLease> = guard
                .buckets
                .get(&key)
                .map(|b| {
                    b.leases
                        .iter()
                        .filter(|l| l.expires_at_ms > now_ms)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            return evaluate_lease_slice(&active, eff_max, params.cost, params.ttl_ms, now_ms, 0);
        }

        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;

        let already_present = guard.buckets.contains_key(&key);
        if !already_present {
            while guard.buckets.len() >= self.max_entries {
                if let Some((_, oldest_key)) = guard.lru.pop_first() {
                    if let Some(removed_bucket) = guard.buckets.remove(&oldest_key) {
                        for lease in removed_bucket.leases {
                            guard.lease_to_bucket.remove(&lease.lease_id);
                        }
                    }
                } else {
                    break;
                }
            }
        } else if let Some(existing) = guard.buckets.get(&key) {
            let old_seq = existing.last_access_seq;
            guard.lru.remove(&old_seq);
        }

        let mut expired_ids = Vec::new();
        let outcome = {
            let bucket = guard
                .buckets
                .entry(key.clone())
                .or_insert_with(|| LeaseBucket {
                    leases: Vec::new(),
                    last_access_seq: seq,
                });
            bucket.last_access_seq = seq;

            let before_len = bucket.leases.len();
            bucket.leases.retain(|lease| {
                if lease.expires_at_ms <= now_ms {
                    expired_ids.push(lease.lease_id.clone());
                    false
                } else {
                    true
                }
            });
            let reclaimed = u64::try_from(before_len - bucket.leases.len()).unwrap_or(0);

            let mut out = evaluate_lease_slice(
                &bucket.leases,
                eff_max,
                params.cost,
                params.ttl_ms,
                now_ms,
                reclaimed,
            );
            if out.acquired {
                bucket.leases.push(ActiveLease {
                    lease_id: params.lease_id.to_owned(),
                    expires_at_ms: out.expires_at_ms,
                    cost: params.cost,
                });
                out.in_flight = bucket.leases.iter().map(|l| l.cost).sum();
                out.remaining = eff_max.saturating_sub(out.in_flight);
            }
            out
        };

        for id in expired_ids {
            guard.lease_to_bucket.remove(&id);
        }
        if outcome.acquired {
            guard
                .lease_to_bucket
                .insert(params.lease_id.to_owned(), key.clone());
        }
        guard.lru.insert(seq, key);
        outcome
    }

    pub fn release(&self, lease_id: &str, now_ms: u64) -> BackendReleaseOutcome {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(key) = guard.lease_to_bucket.remove(lease_id) else {
            return BackendReleaseOutcome {
                released: false,
                in_flight: 0,
                now_ms,
            };
        };

        let mut expired_ids = Vec::new();
        let (released, in_flight) = if let Some(bucket) = guard.buckets.get_mut(&key) {
            bucket.leases.retain(|lease| {
                if lease.expires_at_ms <= now_ms {
                    expired_ids.push(lease.lease_id.clone());
                    false
                } else {
                    true
                }
            });

            let before = bucket.leases.len();
            bucket.leases.retain(|lease| lease.lease_id != lease_id);
            let removed = bucket.leases.len() < before;
            let in_flight: u64 = bucket.leases.iter().map(|l| l.cost).sum();
            (removed, in_flight)
        } else {
            (false, 0)
        };

        for id in expired_ids {
            guard.lease_to_bucket.remove(&id);
        }

        BackendReleaseOutcome {
            released,
            in_flight,
            now_ms,
        }
    }
}

fn evaluate_lease_slice(
    active: &[ActiveLease],
    max_conc: u64,
    cost: u64,
    ttl_ms: u64,
    now_ms: u64,
    reclaimed_expired: u64,
) -> BackendLeaseOutcome {
    let in_flight: u64 = active.iter().map(|l| l.cost).sum();

    if cost > max_conc {
        return BackendLeaseOutcome {
            acquired: false,
            max_concurrency: max_conc,
            in_flight,
            remaining: max_conc.saturating_sub(in_flight),
            expires_at_ms: 0,
            retry_after_ms: ttl_ms,
            reclaimed_expired,
            now_ms,
        };
    }

    if in_flight.saturating_add(cost) <= max_conc {
        let new_in_flight = in_flight.saturating_add(cost);
        return BackendLeaseOutcome {
            acquired: true,
            max_concurrency: max_conc,
            in_flight: new_in_flight,
            remaining: max_conc.saturating_sub(new_in_flight),
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            retry_after_ms: 0,
            reclaimed_expired,
            now_ms,
        };
    }

    let mut sorted: Vec<(u64, u64)> = active.iter().map(|l| (l.expires_at_ms, l.cost)).collect();
    sorted.sort_by_key(|&(exp, _)| exp);

    let needed = in_flight.saturating_add(cost).saturating_sub(max_conc);
    let mut freed = 0_u64;
    let mut retry_after_ms = ttl_ms;
    for (exp, c) in sorted {
        freed = freed.saturating_add(c);
        if freed >= needed {
            retry_after_ms = exp.saturating_sub(now_ms).max(1);
            break;
        }
    }

    BackendLeaseOutcome {
        acquired: false,
        max_concurrency: max_conc,
        in_flight,
        remaining: max_conc.saturating_sub(in_flight),
        expires_at_ms: 0,
        retry_after_ms,
        reclaimed_expired,
        now_ms,
    }
}

fn bucket_key(rule: &RuleRecord, subject: &str) -> String {
    let subject_hash = sha256_hex(subject.as_bytes());
    let spec_tag = &rule.spec_hash[..12.min(rule.spec_hash.len())];
    format!("{}:{spec_tag}:{}", rule.id, &subject_hash[..24])
}

fn initial_bucket_state(algorithm: QuotaAlgorithm, ratio: u8, now_ms: u64) -> BucketState {
    match algorithm {
        QuotaAlgorithm::TokenBucket {
            capacity,
            refill_interval_ms,
            ..
        } => {
            let eff_capacity = scale_value(capacity, ratio);
            BucketState::TokenBucket {
                tokens_scaled: u128::from(eff_capacity) * u128::from(refill_interval_ms),
                last_ts_ms: now_ms,
            }
        }
        QuotaAlgorithm::SlidingWindow { .. } => BucketState::SlidingWindow {
            entries: VecDeque::new(),
        },
    }
}

fn eval_bucket_state(
    state: &mut BucketState,
    algorithm: QuotaAlgorithm,
    ratio: u8,
    cost: u64,
    now_ms: u64,
) -> BackendEvalOutcome {
    match algorithm {
        QuotaAlgorithm::TokenBucket {
            capacity,
            refill_tokens,
            refill_interval_ms,
        } => {
            let eff_capacity = scale_value(capacity, ratio);
            let eff_refill = scale_value(refill_tokens, ratio);
            if !matches!(state, BucketState::TokenBucket { .. }) {
                *state = BucketState::TokenBucket {
                    tokens_scaled: u128::from(eff_capacity) * u128::from(refill_interval_ms),
                    last_ts_ms: now_ms,
                };
            }
            let BucketState::TokenBucket {
                tokens_scaled,
                last_ts_ms,
            } = state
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
            if !matches!(state, BucketState::SlidingWindow { .. }) {
                *state = BucketState::SlidingWindow {
                    entries: VecDeque::new(),
                };
            }
            let BucketState::SlidingWindow { entries } = state else {
                unreachable!("state was ensured to be SlidingWindow");
            };
            eval_sliding_window(entries, eff_limit, window_ms, cost, now_ms)
        }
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
        let mut spec = RuleSpec::simple(id, algorithm);
        spec.failure_mode = Some(FailureMode::FailOpen);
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

        let r3 = limiter.evaluate(&rule, "tenant-b", 2, 2_500);
        assert!(!r3.allowed);
        assert_eq!(r3.retry_after_ms, 500);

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
            assert_eq!(outcome.limit, 5);
            assert!(limiter.len() <= 3);
        }

        assert_eq!(limiter.len(), 3);
        assert_eq!(limiter.evictions(), 17);
    }

    #[test]
    fn dry_run_does_not_mutate_fallback_bucket() {
        let limiter = BoundedMemoryLimiter::new(10, 100);
        let rule = make_rule(
            "dry-run-rule",
            QuotaAlgorithm::TokenBucket {
                capacity: 1,
                refill_tokens: 1,
                refill_interval_ms: 10_000,
            },
        );

        let dry = limiter.evaluate_with_options(&rule, "t1", 1, 5_000, true);
        assert!(dry.allowed);
        assert_eq!(dry.remaining, 0);
        assert!(limiter.is_empty());

        let live = limiter.evaluate(&rule, "t1", 1, 5_000);
        assert!(live.allowed);
        assert_eq!(live.remaining, 0);
    }

    #[test]
    fn fallback_lease_manager_handles_acquire_release_and_ttl_reclaim() {
        let mgr = BoundedMemoryLeaseManager::new(16, 100);
        let rule = make_rule(
            "lease-rule",
            QuotaAlgorithm::TokenBucket {
                capacity: 10,
                refill_tokens: 1,
                refill_interval_ms: 1_000,
            },
        );

        let a1 = mgr.acquire(
            &LeaseAcquireParams {
                rule: &rule,
                subject: "w1",
                lease_id: "lse_m_1",
                max_concurrency: 2,
                cost: 1,
                ttl_ms: 500,
                dry_run: false,
            },
            1_000,
        );
        assert!(a1.acquired);
        assert_eq!(a1.in_flight, 1);
        assert_eq!(a1.remaining, 1);

        let a2 = mgr.acquire(
            &LeaseAcquireParams {
                rule: &rule,
                subject: "w1",
                lease_id: "lse_m_2",
                max_concurrency: 2,
                cost: 1,
                ttl_ms: 800,
                dry_run: false,
            },
            1_100,
        );
        assert!(a2.acquired);
        assert_eq!(a2.in_flight, 2);

        // Full at t=1200 -> retry_after_ms = 1500 - 1200 = 300ms
        let a3 = mgr.acquire(
            &LeaseAcquireParams {
                rule: &rule,
                subject: "w1",
                lease_id: "lse_m_3",
                max_concurrency: 2,
                cost: 1,
                ttl_ms: 500,
                dry_run: false,
            },
            1_200,
        );
        assert!(!a3.acquired);
        assert_eq!(a3.retry_after_ms, 300);

        // At t=1500, lse_m_1 expired -> reclaimed automatically!
        let a4 = mgr.acquire(
            &LeaseAcquireParams {
                rule: &rule,
                subject: "w1",
                lease_id: "lse_m_4",
                max_concurrency: 2,
                cost: 1,
                ttl_ms: 500,
                dry_run: false,
            },
            1_500,
        );
        assert!(a4.acquired);
        assert_eq!(a4.reclaimed_expired, 1);
        assert_eq!(a4.in_flight, 2);

        // Releasing expired lse_m_1 reports released=false; releasing active lse_m_4 succeeds.
        assert!(!mgr.release("lse_m_1", 1_550).released);
        let rel = mgr.release("lse_m_4", 1_550);
        assert!(rel.released);
        assert_eq!(rel.in_flight, 1);
    }
}
