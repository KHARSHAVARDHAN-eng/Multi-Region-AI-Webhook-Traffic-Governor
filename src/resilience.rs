use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::api::ApiErrorResponse;
use crate::audit::{AuditEmitter, AuditEventDraft, AuditEventKind};
use crate::config::{ResilienceConfig, ShedStatus};
use crate::metrics::MetricsRegistry;
use crate::quota::{
    BackendEvalOutcome, BackendLeaseOutcome, BackendReleaseOutcome, Clock, LeaseAcquireParams,
    LeaseBackend, QuotaBackend, QuotaBackendError, RuleRecord, SystemClock,
};
use crate::redis::BoxFuture;
use crate::server::AppState;

static HEADER_BACKPRESSURE: HeaderName = HeaderName::from_static("x-traffic-governor-backpressure");
static HEADER_IN_FLIGHT: HeaderName = HeaderName::from_static("x-traffic-governor-inflight");
static HEADER_QUEUED: HeaderName = HeaderName::from_static("x-traffic-governor-queued");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

impl CircuitState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerSnapshot {
    pub state: CircuitState,
    pub consecutive_failures: u32,
    pub open_remaining_ms: u64,
    pub half_open_in_flight: u32,
    pub half_open_successes: u32,
    pub trips_total: u64,
    pub rejected_total: u64,
}

#[derive(Debug)]
enum BreakerPhase {
    Closed {
        consecutive_failures: u32,
    },
    Open {
        opened_until_ms: u64,
    },
    HalfOpen {
        in_flight_probes: u32,
        successes: u32,
    },
}

struct BreakerInner {
    phase: BreakerPhase,
    trips_total: u64,
    rejected_total: u64,
}

/// Consecutive-failure circuit breaker with timed open cooldown and bounded half-open probes.
#[derive(Clone)]
pub struct RedisCircuitBreaker {
    failure_threshold: u32,
    open_duration_ms: u64,
    half_open_max_probes: u32,
    half_open_success_threshold: u32,
    inner: Arc<Mutex<BreakerInner>>,
    clock: Arc<dyn Clock>,
    audit: AuditEmitter,
    metrics: Option<MetricsRegistry>,
}

impl RedisCircuitBreaker {
    pub fn new(config: &ResilienceConfig, audit: AuditEmitter) -> Self {
        Self::with_clock(config, Arc::new(SystemClock), audit)
    }

    pub fn with_clock(
        config: &ResilienceConfig,
        clock: Arc<dyn Clock>,
        audit: AuditEmitter,
    ) -> Self {
        Self {
            failure_threshold: config.cb_failure_threshold.max(1),
            open_duration_ms: config.cb_open_duration_ms.max(1),
            half_open_max_probes: config.cb_half_open_max_probes.max(1),
            half_open_success_threshold: config.cb_half_open_success_threshold.max(1),
            inner: Arc::new(Mutex::new(BreakerInner {
                phase: BreakerPhase::Closed {
                    consecutive_failures: 0,
                },
                trips_total: 0,
                rejected_total: 0,
            })),
            clock,
            audit,
            metrics: None,
        }
    }

    #[must_use]
    pub fn with_metrics(mut self, metrics: MetricsRegistry) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub fn try_acquire(&self) -> Result<CircuitPermit, u64> {
        let now_ms = self.clock.now_ms();
        let (result, event_draft) = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            match guard.phase {
                BreakerPhase::Closed { .. } => (
                    Ok(CircuitPermit {
                        breaker: self.clone(),
                        is_probe: false,
                        completed: AtomicBool::new(false),
                    }),
                    None,
                ),
                BreakerPhase::Open { opened_until_ms } => {
                    if now_ms < opened_until_ms {
                        guard.rejected_total = guard.rejected_total.saturating_add(1);
                        (Err(opened_until_ms.saturating_sub(now_ms).max(1)), None)
                    } else {
                        guard.phase = BreakerPhase::HalfOpen {
                            in_flight_probes: 1,
                            successes: 0,
                        };
                        let draft = AuditEventDraft {
                            kind: AuditEventKind::CircuitStateChanged,
                            rule_id: None,
                            subject: None,
                            lease_id: None,
                            source: None,
                            detail: "redis circuit breaker transitioned open -> half_open"
                                .to_owned(),
                        };
                        (
                            Ok(CircuitPermit {
                                breaker: self.clone(),
                                is_probe: true,
                                completed: AtomicBool::new(false),
                            }),
                            Some(draft),
                        )
                    }
                }
                BreakerPhase::HalfOpen {
                    ref mut in_flight_probes,
                    ..
                } => {
                    if *in_flight_probes < self.half_open_max_probes {
                        *in_flight_probes = in_flight_probes.saturating_add(1);
                        (
                            Ok(CircuitPermit {
                                breaker: self.clone(),
                                is_probe: true,
                                completed: AtomicBool::new(false),
                            }),
                            None,
                        )
                    } else {
                        guard.rejected_total = guard.rejected_total.saturating_add(1);
                        (Err(self.open_duration_ms.clamp(1, 1_000)), None)
                    }
                }
            }
        };

        if let Some(draft) = event_draft {
            if let Some(ref m) = self.metrics {
                m.record_circuit_transition(CircuitState::Open, CircuitState::HalfOpen);
            }
            self.audit.emit(draft);
        }

        result
    }

    fn on_success(&self, is_probe: bool) {
        let event_draft = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            match guard.phase {
                BreakerPhase::Closed {
                    ref mut consecutive_failures,
                } => {
                    *consecutive_failures = 0;
                    None
                }
                BreakerPhase::HalfOpen {
                    ref mut in_flight_probes,
                    ref mut successes,
                } => {
                    if is_probe {
                        *in_flight_probes = in_flight_probes.saturating_sub(1);
                    }
                    *successes = successes.saturating_add(1);
                    if *successes >= self.half_open_success_threshold {
                        guard.phase = BreakerPhase::Closed {
                            consecutive_failures: 0,
                        };
                        Some(AuditEventDraft {
                            kind: AuditEventKind::CircuitStateChanged,
                            rule_id: None,
                            subject: None,
                            lease_id: None,
                            source: None,
                            detail: "redis circuit breaker transitioned half_open -> closed"
                                .to_owned(),
                        })
                    } else {
                        None
                    }
                }
                BreakerPhase::Open { .. } => None,
            }
        };

        if let Some(draft) = event_draft {
            if let Some(ref m) = self.metrics {
                m.record_circuit_transition(CircuitState::HalfOpen, CircuitState::Closed);
            }
            self.audit.emit(draft);
        }
    }

    fn on_failure(&self, is_probe: bool, reason: &str) {
        let now_ms = self.clock.now_ms();
        let (transition, event_draft) = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            match guard.phase {
                BreakerPhase::Closed {
                    ref mut consecutive_failures,
                } => {
                    *consecutive_failures = consecutive_failures.saturating_add(1);
                    if *consecutive_failures >= self.failure_threshold {
                        let failures = *consecutive_failures;
                        guard.phase = BreakerPhase::Open {
                            opened_until_ms: now_ms.saturating_add(self.open_duration_ms),
                        };
                        guard.trips_total = guard.trips_total.saturating_add(1);
                        (
                            Some((CircuitState::Closed, CircuitState::Open)),
                            Some(AuditEventDraft {
                                kind: AuditEventKind::CircuitStateChanged,
                                rule_id: None,
                                subject: None,
                                lease_id: None,
                                source: None,
                                detail: format!(
                                    "redis circuit breaker transitioned closed -> open after {failures} consecutive failures ({reason})"
                                ),
                            }),
                        )
                    } else {
                        (None, None)
                    }
                }
                BreakerPhase::HalfOpen { .. } => {
                    guard.phase = BreakerPhase::Open {
                        opened_until_ms: now_ms.saturating_add(self.open_duration_ms),
                    };
                    guard.trips_total = guard.trips_total.saturating_add(1);
                    (
                        Some((CircuitState::HalfOpen, CircuitState::Open)),
                        Some(AuditEventDraft {
                            kind: AuditEventKind::CircuitStateChanged,
                            rule_id: None,
                            subject: None,
                            lease_id: None,
                            source: None,
                            detail: format!(
                                "redis circuit breaker re-opened half_open -> open on probe failure ({reason})"
                            ),
                        }),
                    )
                }
                BreakerPhase::Open {
                    ref mut opened_until_ms,
                } => {
                    if is_probe {
                        *opened_until_ms =
                            (*opened_until_ms).max(now_ms.saturating_add(self.open_duration_ms));
                    }
                    (None, None)
                }
            }
        };

        if let Some((from, to)) = transition
            && let Some(ref m) = self.metrics
        {
            m.record_circuit_transition(from, to);
        }
        if let Some(draft) = event_draft {
            self.audit.emit(draft);
        }
    }

    fn on_abort_probe(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let BreakerPhase::HalfOpen {
            ref mut in_flight_probes,
            ..
        } = guard.phase
        {
            *in_flight_probes = in_flight_probes.saturating_sub(1);
        }
    }

    pub fn snapshot(&self) -> CircuitBreakerSnapshot {
        let now_ms = self.clock.now_ms();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        match guard.phase {
            BreakerPhase::Closed {
                consecutive_failures,
            } => CircuitBreakerSnapshot {
                state: CircuitState::Closed,
                consecutive_failures,
                open_remaining_ms: 0,
                half_open_in_flight: 0,
                half_open_successes: 0,
                trips_total: guard.trips_total,
                rejected_total: guard.rejected_total,
            },
            BreakerPhase::Open { opened_until_ms } => CircuitBreakerSnapshot {
                state: CircuitState::Open,
                consecutive_failures: self.failure_threshold,
                open_remaining_ms: opened_until_ms.saturating_sub(now_ms),
                half_open_in_flight: 0,
                half_open_successes: 0,
                trips_total: guard.trips_total,
                rejected_total: guard.rejected_total,
            },
            BreakerPhase::HalfOpen {
                in_flight_probes,
                successes,
            } => CircuitBreakerSnapshot {
                state: CircuitState::HalfOpen,
                consecutive_failures: 0,
                open_remaining_ms: 0,
                half_open_in_flight: in_flight_probes,
                half_open_successes: successes,
                trips_total: guard.trips_total,
                rejected_total: guard.rejected_total,
            },
        }
    }
}

pub struct CircuitPermit {
    breaker: RedisCircuitBreaker,
    is_probe: bool,
    completed: AtomicBool,
}

impl CircuitPermit {
    pub fn record_success(self) {
        if !self.completed.swap(true, Ordering::AcqRel) {
            self.breaker.on_success(self.is_probe);
        }
    }

    pub fn record_failure(self, reason: &str) {
        if !self.completed.swap(true, Ordering::AcqRel) {
            self.breaker.on_failure(self.is_probe, reason);
        }
    }
}

impl Drop for CircuitPermit {
    fn drop(&mut self) {
        if self.is_probe && !self.completed.swap(true, Ordering::AcqRel) {
            self.breaker.on_abort_probe();
        }
    }
}

/// Decorator applying `RedisCircuitBreaker` around any `QuotaBackend`.
pub struct CircuitBreakingQuotaBackend {
    inner: Arc<dyn QuotaBackend>,
    breaker: RedisCircuitBreaker,
}

impl CircuitBreakingQuotaBackend {
    pub fn new(inner: Arc<dyn QuotaBackend>, breaker: RedisCircuitBreaker) -> Self {
        Self { inner, breaker }
    }
}

impl QuotaBackend for CircuitBreakingQuotaBackend {
    fn evaluate<'a>(
        &'a self,
        rule: &'a RuleRecord,
        subject: &'a str,
        cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        Box::pin(async move {
            let permit = match self.breaker.try_acquire() {
                Ok(p) => p,
                Err(retry_after_ms) => {
                    return Err(QuotaBackendError::CircuitOpen { retry_after_ms });
                }
            };

            match self.inner.evaluate(rule, subject, cost).await {
                Ok(out) => {
                    permit.record_success();
                    Ok(out)
                }
                Err(err) => {
                    permit.record_failure(&err.to_string());
                    Err(err)
                }
            }
        })
    }

    fn evaluate_dry_run<'a>(
        &'a self,
        rule: &'a RuleRecord,
        subject: &'a str,
        cost: u64,
    ) -> BoxFuture<'a, Result<BackendEvalOutcome, QuotaBackendError>> {
        Box::pin(async move {
            let permit = match self.breaker.try_acquire() {
                Ok(p) => p,
                Err(retry_after_ms) => {
                    return Err(QuotaBackendError::CircuitOpen { retry_after_ms });
                }
            };

            match self.inner.evaluate_dry_run(rule, subject, cost).await {
                Ok(out) => {
                    permit.record_success();
                    Ok(out)
                }
                Err(err) => {
                    permit.record_failure(&err.to_string());
                    Err(err)
                }
            }
        })
    }
}

/// Decorator applying `RedisCircuitBreaker` around any `LeaseBackend`.
pub struct CircuitBreakingLeaseBackend {
    inner: Arc<dyn LeaseBackend>,
    breaker: RedisCircuitBreaker,
}

impl CircuitBreakingLeaseBackend {
    pub fn new(inner: Arc<dyn LeaseBackend>, breaker: RedisCircuitBreaker) -> Self {
        Self { inner, breaker }
    }
}

impl LeaseBackend for CircuitBreakingLeaseBackend {
    fn acquire<'a>(
        &'a self,
        params: LeaseAcquireParams<'a>,
    ) -> BoxFuture<'a, Result<BackendLeaseOutcome, QuotaBackendError>> {
        Box::pin(async move {
            let permit = match self.breaker.try_acquire() {
                Ok(p) => p,
                Err(retry_after_ms) => {
                    return Err(QuotaBackendError::CircuitOpen { retry_after_ms });
                }
            };

            match self.inner.acquire(params).await {
                Ok(out) => {
                    permit.record_success();
                    Ok(out)
                }
                Err(err) => {
                    permit.record_failure(&err.to_string());
                    Err(err)
                }
            }
        })
    }

    fn release<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<BackendReleaseOutcome, QuotaBackendError>> {
        Box::pin(async move {
            let permit = match self.breaker.try_acquire() {
                Ok(p) => p,
                Err(retry_after_ms) => {
                    return Err(QuotaBackendError::CircuitOpen { retry_after_ms });
                }
            };

            match self.inner.release(lease_id).await {
                Ok(out) => {
                    permit.record_success();
                    Ok(out)
                }
                Err(err) => {
                    permit.record_failure(&err.to_string());
                    Err(err)
                }
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackpressureSnapshot {
    pub max_in_flight: usize,
    pub max_queue_depth: usize,
    pub queue_timeout_ms: u64,
    pub shed_status: ShedStatus,
    pub in_flight: usize,
    pub queued: usize,
    pub shed_total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShedReason {
    QueueFull,
    QueueTimeout,
}

impl ShedReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::QueueTimeout => "queue_timeout",
        }
    }
}

/// Bounded in-flight execution semaphore + bounded admission wait queue for load shedding.
#[derive(Clone)]
pub struct BackpressureController {
    semaphore: Arc<Semaphore>,
    max_in_flight: usize,
    max_queue_depth: usize,
    queue_timeout: Duration,
    shed_status: ShedStatus,
    in_flight: Arc<AtomicUsize>,
    queued: Arc<AtomicUsize>,
    shed_total: Arc<AtomicU64>,
}

impl BackpressureController {
    pub fn new(config: &ResilienceConfig) -> Self {
        let max_in_flight = config.bp_max_in_flight.max(1);
        Self {
            semaphore: Arc::new(Semaphore::new(max_in_flight)),
            max_in_flight,
            max_queue_depth: config.bp_max_queue_depth,
            queue_timeout: config.bp_queue_timeout(),
            shed_status: config.bp_shed_status,
            in_flight: Arc::new(AtomicUsize::new(0)),
            queued: Arc::new(AtomicUsize::new(0)),
            shed_total: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn shed_http_status(&self) -> StatusCode {
        match self.shed_status {
            ShedStatus::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            ShedStatus::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    pub async fn admit(&self) -> Result<InFlightGuard, ShedReason> {
        if let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() {
            return Ok(self.enter_in_flight(permit));
        }

        if self.max_queue_depth == 0 {
            self.shed_total.fetch_add(1, Ordering::Relaxed);
            return Err(ShedReason::QueueFull);
        }

        let Some(queue_guard) = self.try_enter_queue() else {
            self.shed_total.fetch_add(1, Ordering::Relaxed);
            return Err(ShedReason::QueueFull);
        };

        let acquired = tokio::time::timeout(
            self.queue_timeout,
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await;

        drop(queue_guard);

        if let Ok(Ok(permit)) = acquired {
            Ok(self.enter_in_flight(permit))
        } else {
            self.shed_total.fetch_add(1, Ordering::Relaxed);
            Err(ShedReason::QueueTimeout)
        }
    }

    pub fn snapshot(&self) -> BackpressureSnapshot {
        BackpressureSnapshot {
            max_in_flight: self.max_in_flight,
            max_queue_depth: self.max_queue_depth,
            queue_timeout_ms: u64::try_from(self.queue_timeout.as_millis()).unwrap_or(u64::MAX),
            shed_status: self.shed_status,
            in_flight: self.in_flight.load(Ordering::Relaxed),
            queued: self.queued.load(Ordering::Relaxed),
            shed_total: self.shed_total.load(Ordering::Relaxed),
        }
    }

    fn enter_in_flight(&self, permit: OwnedSemaphorePermit) -> InFlightGuard {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        InFlightGuard {
            _permit: permit,
            in_flight: Arc::clone(&self.in_flight),
        }
    }

    fn try_enter_queue(&self) -> Option<QueueGuard> {
        let mut current = self.queued.load(Ordering::Acquire);
        loop {
            if current >= self.max_queue_depth {
                return None;
            }
            match self.queued.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(QueueGuard {
                        queued: Arc::clone(&self.queued),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

pub struct InFlightGuard {
    _permit: OwnedSemaphorePermit,
    in_flight: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

struct QueueGuard {
    queued: Arc<AtomicUsize>,
}

impl Drop for QueueGuard {
    fn drop(&mut self) {
        self.queued.fetch_sub(1, Ordering::AcqRel);
    }
}

pub async fn enforce_backpressure(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if req.uri().path() == "/healthz" {
        return next.run(req).await;
    }

    let path = req.uri().path().to_owned();
    let method = req.method().as_str().to_owned();

    match state.backpressure.admit().await {
        Ok(_guard) => next.run(req).await,
        Err(reason) => {
            state.metrics.record_backpressure_shed(reason);
            let snap = state.backpressure.snapshot();
            state.audit.emit(AuditEventDraft {
                kind: AuditEventKind::BackpressureShed,
                rule_id: None,
                subject: None,
                lease_id: None,
                source: None,
                detail: format!(
                    "shed {method} {path} due to {} (in_flight={}/{}, queued={}/{})",
                    reason.as_str(),
                    snap.in_flight,
                    snap.max_in_flight,
                    snap.queued,
                    snap.max_queue_depth
                ),
            });

            let retry_after_secs = snap.queue_timeout_ms.div_ceil(1_000).max(1);
            let mut resp = (
                state.backpressure.shed_http_status(),
                Json(ApiErrorResponse {
                    error: "overloaded".to_owned(),
                    message: format!(
                        "request shed by backpressure controller ({})",
                        reason.as_str()
                    ),
                    details: Some(serde_json::json!({
                        "reason": reason.as_str(),
                        "in_flight": snap.in_flight,
                        "max_in_flight": snap.max_in_flight,
                        "queued": snap.queued,
                        "max_queue_depth": snap.max_queue_depth,
                    })),
                }),
            )
                .into_response();

            let headers = resp.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                headers.insert(RETRY_AFTER, v);
            }
            if let Ok(v) = HeaderValue::from_str(reason.as_str()) {
                headers.insert(HEADER_BACKPRESSURE.clone(), v);
            }
            if let Ok(v) = HeaderValue::from_str(&snap.in_flight.to_string()) {
                headers.insert(HEADER_IN_FLIGHT.clone(), v);
            }
            if let Ok(v) = HeaderValue::from_str(&snap.queued.to_string()) {
                headers.insert(HEADER_QUEUED.clone(), v);
            }

            resp
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuditConfig;

    struct ManualClock(AtomicU64);

    impl ManualClock {
        fn new(t: u64) -> Self {
            Self(AtomicU64::new(t))
        }
        fn advance(&self, delta: u64) {
            self.0.fetch_add(delta, Ordering::SeqCst);
        }
    }

    impl Clock for ManualClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn circuit_breaker_transitions_closed_open_half_open_and_closed() {
        let cfg = ResilienceConfig {
            cb_failure_threshold: 2,
            cb_open_duration_ms: 1_000,
            cb_half_open_max_probes: 1,
            cb_half_open_success_threshold: 2,
            bp_max_in_flight: 10,
            bp_max_queue_depth: 5,
            bp_queue_timeout_ms: 50,
            bp_shed_status: ShedStatus::ServiceUnavailable,
        };
        let audit = AuditEmitter::in_memory(
            &AuditConfig {
                ring_capacity: 32,
                channel_capacity: 32,
                redis_stream_enabled: false,
                redis_stream_maxlen: 100,
            },
            "us-east-1",
            "tg-test",
        );
        let clock = Arc::new(ManualClock::new(10_000));
        let cb = RedisCircuitBreaker::with_clock(&cfg, clock.clone(), audit.clone());

        // Failure 1 -> still closed
        cb.try_acquire().expect("closed").record_failure("timeout");
        assert_eq!(cb.snapshot().state, CircuitState::Closed);

        // Failure 2 -> trips Open!
        cb.try_acquire().expect("closed").record_failure("timeout");
        assert_eq!(cb.snapshot().state, CircuitState::Open);
        assert_eq!(cb.snapshot().trips_total, 1);

        // While open, fast-fails with remaining cooldown
        let err = cb.try_acquire().err().expect("must reject while open");
        assert_eq!(err, 1_000);
        assert_eq!(cb.snapshot().rejected_total, 1);

        // Advance past open_duration -> HalfOpen probe 1 allowed, 2nd concurrent probe rejected
        clock.advance(1_000);
        let p1 = cb.try_acquire().expect("half-open probe 1");
        assert_eq!(cb.snapshot().state, CircuitState::HalfOpen);
        assert!(cb.try_acquire().is_err(), "max 1 probe at a time");

        // Probe 1 fails -> re-opens immediately!
        p1.record_failure("still down");
        assert_eq!(cb.snapshot().state, CircuitState::Open);
        assert_eq!(cb.snapshot().trips_total, 2);

        // Advance again -> 2 consecutive probe successes close circuit!
        clock.advance(1_000);
        cb.try_acquire().expect("probe a").record_success();
        assert_eq!(cb.snapshot().state, CircuitState::HalfOpen);
        cb.try_acquire().expect("probe b").record_success();
        assert_eq!(cb.snapshot().state, CircuitState::Closed);

        let kinds: Vec<AuditEventKind> = audit
            .recent_events(10)
            .into_iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(
            kinds,
            vec![
                AuditEventKind::CircuitStateChanged, // closed -> open
                AuditEventKind::CircuitStateChanged, // open -> half_open
                AuditEventKind::CircuitStateChanged, // half_open -> open
                AuditEventKind::CircuitStateChanged, // open -> half_open
                AuditEventKind::CircuitStateChanged, // half_open -> closed
            ]
        );
    }
}
