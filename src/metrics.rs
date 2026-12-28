use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::audit::AuditStats;
use crate::config::FailureMode;
use crate::quota::DecisionSource;
use crate::resilience::{BackpressureSnapshot, CircuitBreakerSnapshot, CircuitState, ShedReason};

pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const DURATION_BUCKETS_SECS: [f64; 11] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
];

#[derive(Default)]
struct DecisionCounters {
    allowed_redis: AtomicU64,
    allowed_fallback: AtomicU64,
    denied_redis: AtomicU64,
    denied_fallback: AtomicU64,
    denied_fail_closed: AtomicU64,
    shadow_would_allow_redis: AtomicU64,
    shadow_would_allow_fallback: AtomicU64,
    shadow_would_deny_redis: AtomicU64,
    shadow_would_deny_fallback: AtomicU64,
    shadow_would_deny_fail_closed: AtomicU64,
}

#[derive(Default)]
struct LuaCounters {
    evalsha_token_bucket: AtomicU64,
    evalsha_sliding_window: AtomicU64,
    evalsha_lease_acquire: AtomicU64,
    evalsha_lease_release: AtomicU64,
    noscript_token_bucket: AtomicU64,
    noscript_sliding_window: AtomicU64,
    noscript_lease_acquire: AtomicU64,
    noscript_lease_release: AtomicU64,
}

#[derive(Default)]
struct FallbackCounters {
    quota_fail_open: AtomicU64,
    quota_fail_closed: AtomicU64,
    lease_fail_open: AtomicU64,
    lease_fail_closed: AtomicU64,
}

#[derive(Default)]
struct LeaseCounters {
    acquired_redis: AtomicU64,
    acquired_fallback: AtomicU64,
    denied_redis: AtomicU64,
    denied_fallback: AtomicU64,
    denied_fail_closed: AtomicU64,
    shadow_would_deny: AtomicU64,
    released_redis: AtomicU64,
    released_fallback: AtomicU64,
    release_not_found: AtomicU64,
    reclaimed_redis: AtomicU64,
    reclaimed_fallback: AtomicU64,
}

#[derive(Default)]
struct CircuitTransitionCounters {
    closed_to_open: AtomicU64,
    open_to_half_open: AtomicU64,
    half_open_to_open: AtomicU64,
    half_open_to_closed: AtomicU64,
}

#[derive(Default)]
struct BackpressureReasonCounters {
    queue_full: AtomicU64,
    queue_timeout: AtomicU64,
}

#[derive(Default)]
struct HttpCounters {
    status_2xx: AtomicU64,
    status_401: AtomicU64,
    status_409: AtomicU64,
    status_429: AtomicU64,
    status_4xx_other: AtomicU64,
    status_503: AtomicU64,
    status_5xx_other: AtomicU64,
    duration_buckets: [AtomicU64; 11],
    duration_count: AtomicU64,
    duration_sum_micros: AtomicU64,
}

struct MetricsInner {
    decisions: DecisionCounters,
    lua: LuaCounters,
    fallback: FallbackCounters,
    leases: LeaseCounters,
    auth_denied: AtomicU64,
    cb_transitions: CircuitTransitionCounters,
    bp_reasons: BackpressureReasonCounters,
    http: HttpCounters,
}

/// Lock-free Prometheus metrics registry rendering `OpenMetrics` / Text 0.0.4 output.
#[derive(Clone)]
pub struct MetricsRegistry {
    inner: Arc<MetricsInner>,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(MetricsInner {
                decisions: DecisionCounters::default(),
                lua: LuaCounters::default(),
                fallback: FallbackCounters::default(),
                leases: LeaseCounters::default(),
                auth_denied: AtomicU64::new(0),
                cb_transitions: CircuitTransitionCounters::default(),
                bp_reasons: BackpressureReasonCounters::default(),
                http: HttpCounters::default(),
            }),
        }
    }

    pub fn record_quota_decision(&self, would_allow: bool, shadow: bool, source: DecisionSource) {
        let d = &self.inner.decisions;
        let counter = match (shadow, would_allow, source) {
            (false, true, DecisionSource::Redis) => &d.allowed_redis,
            (false, true, DecisionSource::MemoryFallback | DecisionSource::FailClosed) => {
                &d.allowed_fallback
            }
            (false, false, DecisionSource::Redis) => &d.denied_redis,
            (false, false, DecisionSource::MemoryFallback) => &d.denied_fallback,
            (false, false, DecisionSource::FailClosed) => &d.denied_fail_closed,
            (true, true, DecisionSource::Redis) => &d.shadow_would_allow_redis,
            (true, true, DecisionSource::MemoryFallback | DecisionSource::FailClosed) => {
                &d.shadow_would_allow_fallback
            }
            (true, false, DecisionSource::Redis) => &d.shadow_would_deny_redis,
            (true, false, DecisionSource::MemoryFallback) => &d.shadow_would_deny_fallback,
            (true, false, DecisionSource::FailClosed) => &d.shadow_would_deny_fail_closed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_fallback_activation(&self, is_lease: bool, mode: FailureMode) {
        let f = &self.inner.fallback;
        let counter = match (is_lease, mode) {
            (false, FailureMode::FailOpen) => &f.quota_fail_open,
            (false, FailureMode::FailClosed) => &f.quota_fail_closed,
            (true, FailureMode::FailOpen) => &f.lease_fail_open,
            (true, FailureMode::FailClosed) => &f.lease_fail_closed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_lua_evalsha(&self, script: &str) {
        let l = &self.inner.lua;
        let counter = match script {
            "token_bucket" => &l.evalsha_token_bucket,
            "sliding_window" => &l.evalsha_sliding_window,
            "lease_acquire" => &l.evalsha_lease_acquire,
            "lease_release" => &l.evalsha_lease_release,
            _ => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_lua_noscript_reload(&self, script: &str) {
        let l = &self.inner.lua;
        let counter = match script {
            "token_bucket" => &l.noscript_token_bucket,
            "sliding_window" => &l.noscript_sliding_window,
            "lease_acquire" => &l.noscript_lease_acquire,
            "lease_release" => &l.noscript_lease_release,
            _ => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_lease_acquire(
        &self,
        would_acquire: bool,
        shadow: bool,
        source: DecisionSource,
        reclaimed_expired: u64,
    ) {
        let l = &self.inner.leases;
        if shadow && !would_acquire {
            l.shadow_would_deny.fetch_add(1, Ordering::Relaxed);
        } else if would_acquire && !shadow {
            match source {
                DecisionSource::Redis => l.acquired_redis.fetch_add(1, Ordering::Relaxed),
                DecisionSource::MemoryFallback | DecisionSource::FailClosed => {
                    l.acquired_fallback.fetch_add(1, Ordering::Relaxed)
                }
            };
        } else if !would_acquire {
            match source {
                DecisionSource::Redis => l.denied_redis.fetch_add(1, Ordering::Relaxed),
                DecisionSource::MemoryFallback => l.denied_fallback.fetch_add(1, Ordering::Relaxed),
                DecisionSource::FailClosed => l.denied_fail_closed.fetch_add(1, Ordering::Relaxed),
            };
        }

        if reclaimed_expired > 0 {
            match source {
                DecisionSource::Redis => l
                    .reclaimed_redis
                    .fetch_add(reclaimed_expired, Ordering::Relaxed),
                DecisionSource::MemoryFallback | DecisionSource::FailClosed => l
                    .reclaimed_fallback
                    .fetch_add(reclaimed_expired, Ordering::Relaxed),
            };
        }
    }

    pub fn record_lease_release(&self, released: bool, source: Option<DecisionSource>) {
        let l = &self.inner.leases;
        if !released {
            l.release_not_found.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match source {
            Some(DecisionSource::Redis) => l.released_redis.fetch_add(1, Ordering::Relaxed),
            Some(DecisionSource::MemoryFallback | DecisionSource::FailClosed) | None => {
                l.released_fallback.fetch_add(1, Ordering::Relaxed)
            }
        };
    }

    pub fn record_auth_denied(&self) {
        self.inner.auth_denied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_circuit_transition(&self, from: CircuitState, to: CircuitState) {
        let c = &self.inner.cb_transitions;
        match (from, to) {
            (CircuitState::Closed, CircuitState::Open) => {
                c.closed_to_open.fetch_add(1, Ordering::Relaxed);
            }
            (CircuitState::Open, CircuitState::HalfOpen) => {
                c.open_to_half_open.fetch_add(1, Ordering::Relaxed);
            }
            (CircuitState::HalfOpen, CircuitState::Open) => {
                c.half_open_to_open.fetch_add(1, Ordering::Relaxed);
            }
            (CircuitState::HalfOpen, CircuitState::Closed) => {
                c.half_open_to_closed.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    pub fn record_backpressure_shed(&self, reason: ShedReason) {
        match reason {
            ShedReason::QueueFull => self
                .inner
                .bp_reasons
                .queue_full
                .fetch_add(1, Ordering::Relaxed),
            ShedReason::QueueTimeout => self
                .inner
                .bp_reasons
                .queue_timeout
                .fetch_add(1, Ordering::Relaxed),
        };
    }

    pub fn record_http_request(&self, status: u16, duration: std::time::Duration) {
        let h = &self.inner.http;
        match status {
            200..=299 => h.status_2xx.fetch_add(1, Ordering::Relaxed),
            401 => h.status_401.fetch_add(1, Ordering::Relaxed),
            409 => h.status_409.fetch_add(1, Ordering::Relaxed),
            429 => h.status_429.fetch_add(1, Ordering::Relaxed),
            400..=499 => h.status_4xx_other.fetch_add(1, Ordering::Relaxed),
            503 => h.status_503.fetch_add(1, Ordering::Relaxed),
            _ => h.status_5xx_other.fetch_add(1, Ordering::Relaxed),
        };

        let secs = duration.as_secs_f64();
        for (idx, &bound) in DURATION_BUCKETS_SECS.iter().enumerate() {
            if secs <= bound {
                h.duration_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        h.duration_count.fetch_add(1, Ordering::Relaxed);
        let micros = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        h.duration_sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    pub fn render_prometheus(
        &self,
        audit: &AuditStats,
        cb: &CircuitBreakerSnapshot,
        bp: &BackpressureSnapshot,
    ) -> String {
        let mut out = String::with_capacity(4096);
        self.render_quota(&mut out);
        self.render_fallback_and_lua(&mut out);
        self.render_leases_and_auth(&mut out);
        render_audit_metrics(&mut out, audit);
        self.render_circuit_breaker(&mut out, cb);
        self.render_backpressure(&mut out, bp);
        self.render_http_metrics(&mut out);
        out
    }

    fn render_quota(&self, out: &mut String) {
        let d = &self.inner.decisions;
        let _ = writeln!(
            out,
            "# HELP traffic_governor_quota_decisions_total Quota evaluation decisions by outcome, source, and shadow flag."
        );
        let _ = writeln!(out, "# TYPE traffic_governor_quota_decisions_total counter");
        let rows = [
            ("allowed", "redis", "false", &d.allowed_redis),
            ("allowed", "memory_fallback", "false", &d.allowed_fallback),
            ("denied", "redis", "false", &d.denied_redis),
            ("denied", "memory_fallback", "false", &d.denied_fallback),
            ("denied", "fail_closed", "false", &d.denied_fail_closed),
            ("allowed", "redis", "true", &d.shadow_would_allow_redis),
            (
                "allowed",
                "memory_fallback",
                "true",
                &d.shadow_would_allow_fallback,
            ),
            (
                "shadow_would_deny",
                "redis",
                "true",
                &d.shadow_would_deny_redis,
            ),
            (
                "shadow_would_deny",
                "memory_fallback",
                "true",
                &d.shadow_would_deny_fallback,
            ),
            (
                "shadow_would_deny",
                "fail_closed",
                "true",
                &d.shadow_would_deny_fail_closed,
            ),
        ];
        for (outcome, source, shadow, counter) in rows {
            write_labeled_counter(
                out,
                "traffic_governor_quota_decisions_total",
                &[("outcome", outcome), ("source", source), ("shadow", shadow)],
                counter.load(Ordering::Relaxed),
            );
        }
    }

    fn render_fallback_and_lua(&self, out: &mut String) {
        let f = &self.inner.fallback;
        let l = &self.inner.lua;

        let _ = writeln!(
            out,
            "# HELP traffic_governor_fallback_activations_total Degraded-mode fallback activations when Redis is unavailable or circuit is open."
        );
        let _ = writeln!(
            out,
            "# TYPE traffic_governor_fallback_activations_total counter"
        );
        write_labeled_counter(
            out,
            "traffic_governor_fallback_activations_total",
            &[("operation", "quota"), ("mode", "fail_open")],
            f.quota_fail_open.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_fallback_activations_total",
            &[("operation", "quota"), ("mode", "fail_closed")],
            f.quota_fail_closed.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_fallback_activations_total",
            &[("operation", "lease"), ("mode", "fail_open")],
            f.lease_fail_open.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_fallback_activations_total",
            &[("operation", "lease"), ("mode", "fail_closed")],
            f.lease_fail_closed.load(Ordering::Relaxed),
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_redis_lua_evalsha_total Redis Lua EVALSHA executions by script."
        );
        let _ = writeln!(
            out,
            "# TYPE traffic_governor_redis_lua_evalsha_total counter"
        );
        write_labeled_counter(
            out,
            "traffic_governor_redis_lua_evalsha_total",
            &[("script", "token_bucket")],
            l.evalsha_token_bucket.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_redis_lua_evalsha_total",
            &[("script", "sliding_window")],
            l.evalsha_sliding_window.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_redis_lua_evalsha_total",
            &[("script", "lease_acquire")],
            l.evalsha_lease_acquire.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_redis_lua_evalsha_total",
            &[("script", "lease_release")],
            l.evalsha_lease_release.load(Ordering::Relaxed),
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_redis_lua_noscript_reloads_total Redis Lua NOSCRIPT SCRIPT LOAD fallback reloads by script."
        );
        let _ = writeln!(
            out,
            "# TYPE traffic_governor_redis_lua_noscript_reloads_total counter"
        );
        write_labeled_counter(
            out,
            "traffic_governor_redis_lua_noscript_reloads_total",
            &[("script", "token_bucket")],
            l.noscript_token_bucket.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_redis_lua_noscript_reloads_total",
            &[("script", "sliding_window")],
            l.noscript_sliding_window.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_redis_lua_noscript_reloads_total",
            &[("script", "lease_acquire")],
            l.noscript_lease_acquire.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_redis_lua_noscript_reloads_total",
            &[("script", "lease_release")],
            l.noscript_lease_release.load(Ordering::Relaxed),
        );
    }

    fn render_leases_and_auth(&self, out: &mut String) {
        let l = &self.inner.leases;
        let _ = writeln!(
            out,
            "# HELP traffic_governor_lease_acquires_total Concurrency lease acquire outcomes by source."
        );
        let _ = writeln!(out, "# TYPE traffic_governor_lease_acquires_total counter");
        write_labeled_counter(
            out,
            "traffic_governor_lease_acquires_total",
            &[("outcome", "acquired"), ("source", "redis")],
            l.acquired_redis.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_lease_acquires_total",
            &[("outcome", "acquired"), ("source", "memory_fallback")],
            l.acquired_fallback.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_lease_acquires_total",
            &[("outcome", "denied"), ("source", "redis")],
            l.denied_redis.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_lease_acquires_total",
            &[("outcome", "denied"), ("source", "memory_fallback")],
            l.denied_fallback.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_lease_acquires_total",
            &[("outcome", "denied"), ("source", "fail_closed")],
            l.denied_fail_closed.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_lease_acquires_total",
            &[("outcome", "shadow_would_deny"), ("source", "any")],
            l.shadow_would_deny.load(Ordering::Relaxed),
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_lease_releases_total Concurrency lease release outcomes."
        );
        let _ = writeln!(out, "# TYPE traffic_governor_lease_releases_total counter");
        write_labeled_counter(
            out,
            "traffic_governor_lease_releases_total",
            &[("outcome", "released"), ("source", "redis")],
            l.released_redis.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_lease_releases_total",
            &[("outcome", "released"), ("source", "memory_fallback")],
            l.released_fallback.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_lease_releases_total",
            &[("outcome", "not_found"), ("source", "any")],
            l.release_not_found.load(Ordering::Relaxed),
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_lease_reclaimed_expired_total Expired concurrency leases reclaimed via TTL."
        );
        let _ = writeln!(
            out,
            "# TYPE traffic_governor_lease_reclaimed_expired_total counter"
        );
        write_labeled_counter(
            out,
            "traffic_governor_lease_reclaimed_expired_total",
            &[("source", "redis")],
            l.reclaimed_redis.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_lease_reclaimed_expired_total",
            &[("source", "memory_fallback")],
            l.reclaimed_fallback.load(Ordering::Relaxed),
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_auth_denied_total Unauthorized (401) API-key rejections."
        );
        let _ = writeln!(out, "# TYPE traffic_governor_auth_denied_total counter");
        let _ = writeln!(
            out,
            "traffic_governor_auth_denied_total {}",
            self.inner.auth_denied.load(Ordering::Relaxed)
        );
    }

    fn render_circuit_breaker(&self, out: &mut String, cb: &CircuitBreakerSnapshot) {
        let t = &self.inner.cb_transitions;
        let _ = writeln!(
            out,
            "# HELP traffic_governor_circuit_breaker_state Current Redis circuit breaker state (1 = active)."
        );
        let _ = writeln!(out, "# TYPE traffic_governor_circuit_breaker_state gauge");
        write_labeled_counter(
            out,
            "traffic_governor_circuit_breaker_state",
            &[("state", "closed")],
            u64::from(cb.state == CircuitState::Closed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_circuit_breaker_state",
            &[("state", "open")],
            u64::from(cb.state == CircuitState::Open),
        );
        write_labeled_counter(
            out,
            "traffic_governor_circuit_breaker_state",
            &[("state", "half_open")],
            u64::from(cb.state == CircuitState::HalfOpen),
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_circuit_breaker_consecutive_failures Current consecutive Redis failures."
        );
        let _ = writeln!(
            out,
            "# TYPE traffic_governor_circuit_breaker_consecutive_failures gauge"
        );
        let _ = writeln!(
            out,
            "traffic_governor_circuit_breaker_consecutive_failures {}",
            cb.consecutive_failures
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_circuit_breaker_trips_total Total times the Redis circuit breaker opened."
        );
        let _ = writeln!(
            out,
            "# TYPE traffic_governor_circuit_breaker_trips_total counter"
        );
        let _ = writeln!(
            out,
            "traffic_governor_circuit_breaker_trips_total {}",
            cb.trips_total
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_circuit_breaker_rejected_total Calls fast-failed by open/saturated circuit breaker."
        );
        let _ = writeln!(
            out,
            "# TYPE traffic_governor_circuit_breaker_rejected_total counter"
        );
        let _ = writeln!(
            out,
            "traffic_governor_circuit_breaker_rejected_total {}",
            cb.rejected_total
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_circuit_breaker_transitions_total Circuit breaker state transitions."
        );
        let _ = writeln!(
            out,
            "# TYPE traffic_governor_circuit_breaker_transitions_total counter"
        );
        write_labeled_counter(
            out,
            "traffic_governor_circuit_breaker_transitions_total",
            &[("from", "closed"), ("to", "open")],
            t.closed_to_open.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_circuit_breaker_transitions_total",
            &[("from", "open"), ("to", "half_open")],
            t.open_to_half_open.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_circuit_breaker_transitions_total",
            &[("from", "half_open"), ("to", "open")],
            t.half_open_to_open.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_circuit_breaker_transitions_total",
            &[("from", "half_open"), ("to", "closed")],
            t.half_open_to_closed.load(Ordering::Relaxed),
        );
    }

    fn render_backpressure(&self, out: &mut String, bp: &BackpressureSnapshot) {
        let _ = writeln!(
            out,
            "# HELP traffic_governor_backpressure_in_flight Current in-flight /v1 requests."
        );
        let _ = writeln!(out, "# TYPE traffic_governor_backpressure_in_flight gauge");
        let _ = writeln!(
            out,
            "traffic_governor_backpressure_in_flight {}",
            bp.in_flight
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_backpressure_queued Current queued /v1 requests waiting for admission."
        );
        let _ = writeln!(out, "# TYPE traffic_governor_backpressure_queued gauge");
        let _ = writeln!(out, "traffic_governor_backpressure_queued {}", bp.queued);

        let _ = writeln!(
            out,
            "# HELP traffic_governor_backpressure_shed_total Requests shed by backpressure controller by reason."
        );
        let _ = writeln!(
            out,
            "# TYPE traffic_governor_backpressure_shed_total counter"
        );
        write_labeled_counter(
            out,
            "traffic_governor_backpressure_shed_total",
            &[("reason", "queue_full")],
            self.inner.bp_reasons.queue_full.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_backpressure_shed_total",
            &[("reason", "queue_timeout")],
            self.inner.bp_reasons.queue_timeout.load(Ordering::Relaxed),
        );
    }

    fn render_http_metrics(&self, out: &mut String) {
        let h = &self.inner.http;
        let _ = writeln!(
            out,
            "# HELP traffic_governor_http_requests_total HTTP requests completed by status class."
        );
        let _ = writeln!(out, "# TYPE traffic_governor_http_requests_total counter");
        write_labeled_counter(
            out,
            "traffic_governor_http_requests_total",
            &[("status", "2xx")],
            h.status_2xx.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_http_requests_total",
            &[("status", "401")],
            h.status_401.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_http_requests_total",
            &[("status", "409")],
            h.status_409.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_http_requests_total",
            &[("status", "429")],
            h.status_429.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_http_requests_total",
            &[("status", "4xx")],
            h.status_4xx_other.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_http_requests_total",
            &[("status", "503")],
            h.status_503.load(Ordering::Relaxed),
        );
        write_labeled_counter(
            out,
            "traffic_governor_http_requests_total",
            &[("status", "5xx")],
            h.status_5xx_other.load(Ordering::Relaxed),
        );

        let _ = writeln!(
            out,
            "# HELP traffic_governor_http_request_duration_seconds HTTP request latency histogram."
        );
        let _ = writeln!(
            out,
            "# TYPE traffic_governor_http_request_duration_seconds histogram"
        );
        for (idx, &bound) in DURATION_BUCKETS_SECS.iter().enumerate() {
            let count = h.duration_buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "traffic_governor_http_request_duration_seconds_bucket{{le=\"{bound}\"}} {count}"
            );
        }
        let total = h.duration_count.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "traffic_governor_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {total}"
        );
        #[allow(clippy::cast_precision_loss)]
        let sum_secs = h.duration_sum_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let _ = writeln!(
            out,
            "traffic_governor_http_request_duration_seconds_sum {sum_secs:.6}"
        );
        let _ = writeln!(
            out,
            "traffic_governor_http_request_duration_seconds_count {total}"
        );
    }
}

fn render_audit_metrics(out: &mut String, audit: &AuditStats) {
    let _ = writeln!(
        out,
        "# HELP traffic_governor_audit_emitted_total Total audit events emitted."
    );
    let _ = writeln!(out, "# TYPE traffic_governor_audit_emitted_total counter");
    let _ = writeln!(
        out,
        "traffic_governor_audit_emitted_total {}",
        audit.emitted_total
    );

    let _ = writeln!(
        out,
        "# HELP traffic_governor_audit_ring_entries Current audit events retained in memory ring."
    );
    let _ = writeln!(out, "# TYPE traffic_governor_audit_ring_entries gauge");
    let _ = writeln!(
        out,
        "traffic_governor_audit_ring_entries {}",
        audit.ring_len
    );

    let _ = writeln!(
        out,
        "# HELP traffic_governor_audit_ring_evicted_total Oldest audit events evicted on ring overflow."
    );
    let _ = writeln!(
        out,
        "# TYPE traffic_governor_audit_ring_evicted_total counter"
    );
    let _ = writeln!(
        out,
        "traffic_governor_audit_ring_evicted_total {}",
        audit.ring_evicted_total
    );

    let _ = writeln!(
        out,
        "# HELP traffic_governor_audit_sink_written_total Audit events written to downstream sink."
    );
    let _ = writeln!(
        out,
        "# TYPE traffic_governor_audit_sink_written_total counter"
    );
    let _ = writeln!(
        out,
        "traffic_governor_audit_sink_written_total {}",
        audit.sink_written_total
    );

    let _ = writeln!(
        out,
        "# HELP traffic_governor_audit_sink_dropped_total Audit events dropped under sink backpressure."
    );
    let _ = writeln!(
        out,
        "# TYPE traffic_governor_audit_sink_dropped_total counter"
    );
    let _ = writeln!(
        out,
        "traffic_governor_audit_sink_dropped_total {}",
        audit.sink_dropped_total
    );

    let _ = writeln!(
        out,
        "# HELP traffic_governor_audit_sink_errors_total Audit sink write errors."
    );
    let _ = writeln!(
        out,
        "# TYPE traffic_governor_audit_sink_errors_total counter"
    );
    let _ = writeln!(
        out,
        "traffic_governor_audit_sink_errors_total {}",
        audit.sink_errors_total
    );
}

fn write_labeled_counter(out: &mut String, metric: &str, labels: &[(&str, &str)], value: u64) {
    let _ = write!(out, "{metric}{{");
    for (idx, &(k, v)) in labels.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{k}=\"{v}\"");
    }
    let _ = writeln!(out, "}} {value}");
}
