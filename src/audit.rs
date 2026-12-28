use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::config::AuditConfig;
use crate::quota::{Clock, DecisionSource, SystemClock};
use crate::redis::LiveRedisProbe;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    RuleCreated,
    RuleUpdated,
    RuleConflict,
    QuotaDenied,
    QuotaShadowWouldDeny,
    LeaseAcquired,
    LeaseDenied,
    LeaseReleased,
    DegradedModeEntered,
    DegradedModeRecovered,
    CircuitStateChanged,
    BackpressureShed,
    AuthDenied,
}

impl AuditEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RuleCreated => "rule_created",
            Self::RuleUpdated => "rule_updated",
            Self::RuleConflict => "rule_conflict",
            Self::QuotaDenied => "quota_denied",
            Self::QuotaShadowWouldDeny => "quota_shadow_would_deny",
            Self::LeaseAcquired => "lease_acquired",
            Self::LeaseDenied => "lease_denied",
            Self::LeaseReleased => "lease_released",
            Self::DegradedModeEntered => "degraded_mode_entered",
            Self::DegradedModeRecovered => "degraded_mode_recovered",
            Self::CircuitStateChanged => "circuit_state_changed",
            Self::BackpressureShed => "backpressure_shed",
            Self::AuthDenied => "auth_denied",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: u64,
    pub timestamp_ms: u64,
    pub kind: AuditEventKind,
    pub region: String,
    pub instance_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<DecisionSource>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct AuditEventDraft {
    pub kind: AuditEventKind,
    pub rule_id: Option<String>,
    pub subject: Option<String>,
    pub lease_id: Option<String>,
    pub source: Option<DecisionSource>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditStats {
    pub emitted_total: u64,
    pub ring_len: usize,
    pub ring_capacity: usize,
    pub ring_evicted_total: u64,
    pub sink_enabled: bool,
    pub sink_written_total: u64,
    pub sink_dropped_total: u64,
    pub sink_errors_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventsResponse {
    pub events: Vec<AuditEvent>,
    pub stats: AuditStats,
}

struct AuditCounters {
    next_id: AtomicU64,
    emitted_total: AtomicU64,
    ring_evicted_total: AtomicU64,
    sink_written_total: AtomicU64,
    sink_dropped_total: AtomicU64,
    sink_errors_total: AtomicU64,
}

impl AuditCounters {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(0),
            emitted_total: AtomicU64::new(0),
            ring_evicted_total: AtomicU64::new(0),
            sink_written_total: AtomicU64::new(0),
            sink_dropped_total: AtomicU64::new(0),
            sink_errors_total: AtomicU64::new(0),
        }
    }
}

/// Non-blocking, strictly bounded audit event emitter backed by an in-memory ring buffer
/// and an optional bounded async sink (e.g. Redis Stream `XADD`).
#[derive(Clone)]
pub struct AuditEmitter {
    region: Arc<str>,
    instance_id: Arc<str>,
    ring_capacity: usize,
    ring: Arc<Mutex<VecDeque<AuditEvent>>>,
    sink_tx: Option<mpsc::Sender<AuditEvent>>,
    counters: Arc<AuditCounters>,
    clock: Arc<dyn Clock>,
}

impl AuditEmitter {
    pub fn in_memory(
        config: &AuditConfig,
        region: impl Into<String>,
        instance_id: impl Into<String>,
    ) -> Self {
        Self::new_internal(config, region, instance_id, None, Arc::new(SystemClock))
    }

    pub fn with_channel_sink(
        config: &AuditConfig,
        region: impl Into<String>,
        instance_id: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> (Self, mpsc::Receiver<AuditEvent>) {
        let (tx, rx) = mpsc::channel(config.channel_capacity.max(1));
        let emitter = Self::new_internal(config, region, instance_id, Some(tx), clock);
        (emitter, rx)
    }

    pub fn with_redis_stream(
        config: &AuditConfig,
        region: impl Into<String>,
        instance_id: impl Into<String>,
        probe: Arc<LiveRedisProbe>,
        key_prefix: impl Into<String>,
        write_timeout: Duration,
    ) -> Self {
        if !config.redis_stream_enabled {
            return Self::in_memory(config, region, instance_id);
        }

        let (tx, mut rx) = mpsc::channel::<AuditEvent>(config.channel_capacity.max(1));
        let emitter =
            Self::new_internal(config, region, instance_id, Some(tx), Arc::new(SystemClock));
        let counters = Arc::clone(&emitter.counters);
        let stream_key = format!("{}:audit:events", key_prefix.into());
        let maxlen = config.redis_stream_maxlen;

        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                match write_event_to_redis_stream(
                    &probe,
                    &stream_key,
                    maxlen,
                    &event,
                    write_timeout,
                )
                .await
                {
                    Ok(()) => {
                        counters.sink_written_total.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => {
                        counters.sink_errors_total.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(
                            error = %err,
                            event_id = event.id,
                            kind = event.kind.as_str(),
                            "Failed to append audit event to Redis stream"
                        );
                    }
                }
            }
        });

        emitter
    }

    fn new_internal(
        config: &AuditConfig,
        region: impl Into<String>,
        instance_id: impl Into<String>,
        sink_tx: Option<mpsc::Sender<AuditEvent>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let cap = config.ring_capacity.max(1);
        Self {
            region: Arc::from(region.into()),
            instance_id: Arc::from(instance_id.into()),
            ring_capacity: cap,
            ring: Arc::new(Mutex::new(VecDeque::with_capacity(cap.min(1_024)))),
            sink_tx,
            counters: Arc::new(AuditCounters::new()),
            clock,
        }
    }

    /// Emits an audit event strictly non-blockingly. Never awaits or stalls callers.
    pub fn emit(&self, draft: AuditEventDraft) -> AuditEvent {
        let id = self.counters.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let timestamp_ms = self.clock.now_ms();
        let event = AuditEvent {
            id,
            timestamp_ms,
            kind: draft.kind,
            region: self.region.to_string(),
            instance_id: self.instance_id.to_string(),
            rule_id: draft.rule_id,
            subject: draft.subject,
            lease_id: draft.lease_id,
            source: draft.source,
            detail: draft.detail,
        };

        self.counters.emitted_total.fetch_add(1, Ordering::Relaxed);

        {
            let mut ring = self
                .ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if ring.len() >= self.ring_capacity {
                ring.pop_front();
                self.counters
                    .ring_evicted_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            ring.push_back(event.clone());
        }

        if let Some(tx) = &self.sink_tx
            && tx.try_send(event.clone()).is_err()
        {
            self.counters
                .sink_dropped_total
                .fetch_add(1, Ordering::Relaxed);
        }

        event
    }

    pub fn record_sink_written(&self) {
        self.counters
            .sink_written_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn recent_events(&self, limit: usize) -> Vec<AuditEvent> {
        let ring = self
            .ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let take = limit.min(ring.len());
        ring.iter()
            .rev()
            .take(take)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    pub fn stats(&self) -> AuditStats {
        let ring_len = self
            .ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();

        AuditStats {
            emitted_total: self.counters.emitted_total.load(Ordering::Relaxed),
            ring_len,
            ring_capacity: self.ring_capacity,
            ring_evicted_total: self.counters.ring_evicted_total.load(Ordering::Relaxed),
            sink_enabled: self.sink_tx.is_some(),
            sink_written_total: self.counters.sink_written_total.load(Ordering::Relaxed),
            sink_dropped_total: self.counters.sink_dropped_total.load(Ordering::Relaxed),
            sink_errors_total: self.counters.sink_errors_total.load(Ordering::Relaxed),
        }
    }

    pub fn snapshot(&self, limit: usize) -> AuditEventsResponse {
        let events = self.recent_events(limit);
        let stats = self.stats();
        AuditEventsResponse { events, stats }
    }
}

pub fn system_now_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

async fn write_event_to_redis_stream(
    probe: &LiveRedisProbe,
    stream_key: &str,
    maxlen: usize,
    event: &AuditEvent,
    timeout: Duration,
) -> Result<(), String> {
    let payload = serde_json::to_string(event).map_err(|e| e.to_string())?;
    let fut = async {
        let mut conn = probe.get_connection().await.map_err(|e| e.to_string())?;
        let mut cmd = redis::cmd("XADD");
        cmd.arg(stream_key)
            .arg("MAXLEN")
            .arg("~")
            .arg(maxlen)
            .arg("*")
            .arg("id")
            .arg(event.id)
            .arg("kind")
            .arg(event.kind.as_str())
            .arg("ts_ms")
            .arg(event.timestamp_ms)
            .arg("payload")
            .arg(&payload);

        let _: String = cmd
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<(), String>(())
    };

    if let Ok(res) = tokio::time::timeout(timeout, fut).await {
        res
    } else {
        Err("redis stream XADD timed out".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_evicts_oldest_and_counts_sink_backpressure_drops() {
        let cfg = AuditConfig {
            ring_capacity: 3,
            channel_capacity: 2,
            redis_stream_enabled: false,
            redis_stream_maxlen: 100,
        };
        let (emitter, mut rx) =
            AuditEmitter::with_channel_sink(&cfg, "us-east-1", "tg-1", Arc::new(SystemClock));

        for i in 1..=7 {
            emitter.emit(AuditEventDraft {
                kind: AuditEventKind::QuotaDenied,
                rule_id: Some("r1".to_owned()),
                subject: Some(format!("s{i}")),
                lease_id: None,
                source: Some(DecisionSource::Redis),
                detail: format!("denied #{i}"),
            });
        }

        let stats = emitter.stats();
        assert_eq!(stats.emitted_total, 7);
        assert_eq!(stats.ring_len, 3);
        assert_eq!(stats.ring_evicted_total, 4);
        assert_eq!(stats.sink_dropped_total, 5); // channel held 2, dropped 5 non-blockingly!

        let recent = emitter.recent_events(10);
        let ids: Vec<u64> = recent.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![5, 6, 7]);

        // Drain the 2 buffered events from the channel without blocking.
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
    }
}
