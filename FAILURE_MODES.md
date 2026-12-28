# Failure Modes & Operational Playbook

This document catalogs the failure modes engineered into **Traffic Governor**, detailing exact runtime behavior, HTTP responses and headers, Prometheus alerts/metrics, audit events, configuration knobs, and mitigation steps.

## Quick Reference Matrix

| Failure Mode | Trigger | Default HTTP Outcome | Key Prometheus Metrics | Audit Event(s) |
| --- | --- | --- | --- | --- |
| [1. Redis Outage & Timeouts](#1-redis-outage--timeouts) | TCP error, pool failure, or `REDIS_EVAL_TIMEOUT_MS` exceeded | `503` (`fail_closed`, default) or `200`/`429` via LRU (`fail_open`) | `traffic_governor_fallback_activations_total`, `traffic_governor_quota_decisions_total` | `degraded_mode_entered`, `degraded_mode_recovered` |
| [2. Redis `NOSCRIPT` Flush](#2-redis-noscript-script-cache-flush) | Redis restart, failover, or `SCRIPT FLUSH` | Transparent (`200`/`429`, zero client error) | `traffic_governor_redis_lua_noscript_reloads_total`, `traffic_governor_redis_lua_evalsha_total` | None (auto-healed) |
| [3. Circuit-Breaker Open / Half-Open Thrashing](#3-circuit-breaker-open--half-open-thrashing) | `CB_FAILURE_THRESHOLD` consecutive Redis errors/timeouts | Fast-fail to `fail_open` LRU or `503` (`fail_closed`) without waiting on Redis | `traffic_governor_circuit_breaker_state`, `traffic_governor_circuit_breaker_trips_total`, `traffic_governor_circuit_breaker_transitions_total`, `traffic_governor_circuit_breaker_rejected_total` | `circuit_state_changed` |
| [4. Backpressure Saturation](#4-backpressure-saturation--load-shedding) | In-flight `/v1/*` requests exceed `BP_MAX_IN_FLIGHT` + `BP_MAX_QUEUE_DEPTH` or `BP_QUEUE_TIMEOUT_MS` | `503` (or `429` via `BP_SHED_STATUS`) + `Retry-After` (`/healthz` & `/metrics` exempt) | `traffic_governor_backpressure_in_flight`, `traffic_governor_backpressure_queued`, `traffic_governor_backpressure_shed_total` | `backpressure_shed` |
| [5. Audit Ring Overflow & Sink Drops](#5-audit-ring-overflow--downstream-sink-drops) | Event rate exceeds `AUDIT_RING_CAPACITY`, bounded MPSC `AUDIT_CHANNEL_CAPACITY`, or Redis Stream latency | Zero impact on request path (strictly non-blocking) | `traffic_governor_audit_ring_evicted_total`, `traffic_governor_audit_sink_dropped_total`, `traffic_governor_audit_sink_errors_total` | Self-reported in `GET /v1/audit/events` `stats` |
| [6. Lease TTL Races & Hung Workers](#6-concurrency-lease-ttl-races--hung-downstream-workers) | Slow/crashed webhook workers exceed lease TTL or race on acquire/release | Late release -> `404 lease_not_found`; racing acquirers serialized atomically in Redis Lua | `traffic_governor_lease_reclaimed_expired_total`, `traffic_governor_lease_releases_total{outcome="not_found"}` | `lease_acquired`, `lease_denied`, `lease_released` |
| [7. Rule Spec Hash Conflicts](#7-rule-spec-hash-conflicts--concurrent-config-writes) | Concurrent or stale `POST /v1/rules` modifying an existing `id` without matching `expected_spec_hash` / `If-Match` | `409 Conflict` (`spec_hash_conflict` / `missing_expected_rule`) | `traffic_governor_http_requests_total{status="409"}` | `rule_conflict`, `rule_updated` |

---

## 1. Redis Outage & Timeouts

### Symptoms & Causes
- Redis process restart, network partition, cross-AZ latency spike, or blocked Redis command exceeding `REDIS_EVAL_TIMEOUT_MS` (default `250ms`).
- `GET /healthz` returns `503 Service Unavailable` with `"status": "unhealthy"` and `"checks": {"redis": {"status": "error"}}` when `PING` fails within `REDIS_HEALTHCHECK_TIMEOUT_MS` (default `1000ms`).

### Exact Code Behavior
- Every Redis Lua evaluation (`token_bucket`, `sliding_window`, `lease_acquire`, `lease_release`) runs inside `tokio::time::timeout(eval_timeout, ...)`. On timeout, `LiveRedisProbe::reset_connection()` drops the potentially wedged multiplexed connection handle so subsequent calls reconnect cleanly instead of piling up behind a stalled socket.
- Each rule resolves an `effective_failure_mode` (`rule.failure_mode` if set, otherwise `QUOTA_DEFAULT_FAILURE_MODE`, defaulting to `fail_closed`):
  - **`fail_closed` (default):** Rejects quota evaluations and lease acquisitions with HTTP `503 Service Unavailable`, `Retry-After` header, `X-Traffic-Governor-Source: fail_closed`, `X-Traffic-Governor-Degraded: true`, and increments `traffic_governor_fallback_activations_total{mode="fail_closed"}`. In shadow/dry-run mode, returns `200 OK` with `X-Traffic-Governor-Would-Allow: false`.
  - **`fail_open`:** Routes evaluation to a bounded in-memory LRU limiter (`FALLBACK_MAX_ENTRIES`, default `10000`) whose per-node capacity is scaled by `FALLBACK_CAPACITY_RATIO_PCT` (default `100%`, configurable down to e.g. `25%` across a 4-node fleet to prevent global overspend during regional Redis loss). Responses carry `X-Traffic-Governor-Source: memory_fallback` and `X-Traffic-Governor-Degraded: true`.
- Transitions into and out of degraded mode emit `degraded_mode_entered` and `degraded_mode_recovered` audit events once per transition edge (avoiding log/audit storms).

### Configuration & Mitigation
- **Knobs:** `REDIS_CONNECT_TIMEOUT_MS`, `REDIS_EVAL_TIMEOUT_MS`, `REDIS_HEALTHCHECK_TIMEOUT_MS`, `QUOTA_DEFAULT_FAILURE_MODE`, `FALLBACK_MAX_ENTRIES`, `FALLBACK_CAPACITY_RATIO_PCT`.
- **Mitigation:** For multi-instance deployments using `fail_open`, set `FALLBACK_CAPACITY_RATIO_PCT` roughly to `100 / N` (where `N` is the active instance count per region) so local fallbacks do not multiply global burst allowance during a Redis outage. Keep safety-critical billing/AI spend rules explicitly `fail_closed`.

---

## 2. Redis `NOSCRIPT` Script Cache Flush

### Symptoms & Causes
- Redis executes `SCRIPT FLUSH`, restarts without RDB/AOF script persistence, or fails over to a replica whose Lua script cache is cold.
- `EVALSHA` returns a `NOSCRIPT No matching script` error from Redis.

### Exact Code Behavior
- All four Lua scripts (`token_bucket`, `sliding_window`, `lease_acquire`, `lease_release`) precompute their SHA-1 digest at startup via `CompiledLuaScript::new(...)`.
- On every evaluation, `evalsha_with_fallback` issues `EVALSHA <sha1>` and increments `traffic_governor_redis_lua_evalsha_total{script="..."}`.
- If Redis replies with `NOSCRIPT`, the backend immediately invokes `SCRIPT LOAD <source>`, increments `traffic_governor_redis_lua_noscript_reloads_total{script="..."}`, and retries `EVALSHA` within the same request timeout budget—with zero `5xx` errors surfaced to callers and without counting a `NOSCRIPT` reload as a circuit-breaker failure.
- Non-`NOSCRIPT` connection/IO errors reset the pooled Redis connection and bubble up to the circuit breaker.

### Observability & Mitigation
- **Alerting:** A single bump in `traffic_governor_redis_lua_noscript_reloads_total` per script is normal on cold Redis startup or primary failover. Sustained increases indicate another client is periodically calling `SCRIPT FLUSH` or Redis is crash-looping.
- **Verification:** Covered by live integration tests `redis_lua_evalsha_reloads_after_script_flush` and `live_redis_metrics_track_lua_evalsha_noscript_and_lease_reclaim`.

---

## 3. Circuit-Breaker Open & Half-Open Thrashing

### Symptoms & Causes
- A brownout or hard Redis outage causes consecutive timeouts/errors. Without a breaker, every incoming request stalls for `REDIS_EVAL_TIMEOUT_MS` (e.g., `250ms`), exhausting worker tasks and tripping backpressure.
- During a flaky recovery, Redis may accept one probe and fail the next, causing `open <-> half_open` oscillation (thrashing).

### Exact Code Behavior
- `RedisCircuitBreaker` wraps both `RedisQuotaBackend` and `RedisLeaseBackend` in a shared state machine (`closed -> open -> half_open -> closed`):
  - **Closed -> Open:** After `CB_FAILURE_THRESHOLD` (default `5`) consecutive Redis errors/timeouts, transitions to `open` for `CB_OPEN_DURATION_MS` (default `5000ms`), increments `trips_total`, and emits `circuit_state_changed`. While `open`, `try_acquire()` immediately returns `QuotaBackendError::CircuitOpen` (incrementing `rejected_total`) so callers hit `fail_open` fallback or `fail_closed` `503` in sub-millisecond time instead of waiting `250ms`.
  - **Open -> Half-Open:** Once `now_ms >= opened_until_ms`, at most `CB_HALF_OPEN_MAX_PROBES` (default `1`) concurrent probe request is admitted to Redis; concurrent callers beyond the probe cap continue fast-failing with `CircuitOpen` (preventing thundering-herd probe storms).
  - **Drop-safe probe permits:** `CircuitPermit` implements `Drop`—if an in-flight probe task is cancelled (e.g., client disconnect), `on_abort_probe()` decrements `in_flight_probes` so the breaker can never deadlock in `half_open`.
  - **Half-Open -> Closed vs Open:** Requires `CB_HALF_OPEN_SUCCESS_THRESHOLD` (default `2`) successful probes to close. Any single failed probe immediately re-opens the breaker for a fresh `CB_OPEN_DURATION_MS` cooldown (`half_open -> open`).

### Observability & Mitigation
- **Inspect live state:** `GET /v1/resilience/status` returns `circuit_breaker` (`state`, `consecutive_failures`, `open_remaining_ms`, `half_open_in_flight`, `half_open_successes`, `trips_total`, `rejected_total`).
- **Metrics:** Monitor `traffic_governor_circuit_breaker_state{state="open"}` and `rate(traffic_governor_circuit_breaker_transitions_total{from="half_open",to="open"}[5m])` to detect half-open thrashing.
- **Mitigation:** If half-open thrashing occurs during a partial Redis degradation, increase `CB_OPEN_DURATION_MS` (e.g., `10000`–`30000`) and `CB_HALF_OPEN_SUCCESS_THRESHOLD` (e.g., `3`–`5`), while keeping `CB_HALF_OPEN_MAX_PROBES=1`.

---

## 4. Backpressure Saturation & Load Shedding

### Symptoms & Causes
- Sudden webhook storm or downstream Redis slowness causes in-flight `/v1/*` handlers to saturate concurrency slots (`BP_MAX_IN_FLIGHT`, default `256`).
- Without bounded admission queues, unbounded Tokio task queues grow memory and tail latency until OOM or cascading timeouts.

### Exact Code Behavior
- `enforce_backpressure` middleware guards all `/v1/*` routes using an `Arc<Semaphore>` (`BP_MAX_IN_FLIGHT`) plus a lock-free CAS-bounded wait queue (`BP_MAX_QUEUE_DEPTH`, default `64`) with a strict wait cap (`BP_QUEUE_TIMEOUT_MS`, default `200ms`).
- **Immediate shed (`queue_full`):** When all in-flight permits are busy and `queued >= max_queue_depth` (or `max_queue_depth == 0`), the request is rejected immediately without awaiting.
- **Timeout shed (`queue_timeout`):** When a queued request fails to acquire an in-flight permit within `BP_QUEUE_TIMEOUT_MS`, it drops its queue slot and is rejected.
- **HTTP response:** Returns `BP_SHED_STATUS` (default `503 Service Unavailable`; configurable to `429 Too Many Requests`), JSON error `"error": "overloaded"`, `Retry-After` (in seconds, `ceil(queue_timeout_ms / 1000).max(1)`), and diagnostic headers `X-Traffic-Governor-Backpressure: queue_full|queue_timeout`, `X-Traffic-Governor-Inflight`, and `X-Traffic-Governor-Queued`.
- **Control-plane exemption:** `GET /healthz` and `GET /metrics` bypass the backpressure middleware so Kubernetes/ECS liveness probes and Prometheus scrapes remain responsive during full saturation.

### Observability & Mitigation
- **Metrics:** `traffic_governor_backpressure_in_flight`, `traffic_governor_backpressure_queued`, and `traffic_governor_backpressure_shed_total{reason="queue_full|queue_timeout"}`.
- **Audit:** Emits `backpressure_shed` events with active `in_flight` and `queued` counts.
- **Mitigation:** Size `BP_MAX_IN_FLIGHT` to match Redis connection concurrency and CPU cores, keep `BP_QUEUE_TIMEOUT_MS` strictly below client HTTP timeout SLAs, and scale horizontally when sustained `in_flight / max_in_flight > 0.75`.

---

## 5. Audit Ring Overflow & Downstream Sink Drops

### Symptoms & Causes
- High denial rates (e.g., an abusive webhook spike generating thousands of `quota_denied` or `backpressure_shed` events per second) or a degraded Redis Stream sink.
- Blocking request handlers to wait for audit persistence would turn an observability sink slowdown into a traffic outage.

### Exact Code Behavior
- `AuditEmitter::emit()` is **strictly synchronous and non-blocking**—it never awaits network I/O on the request path:
  1. **Bounded memory ring (`AUDIT_RING_CAPACITY`, default `1024`):** When full, pops the oldest entry (`VecDeque::pop_front`) and increments `ring_evicted_total`. Recent events remain queryable via `GET /v1/audit/events?limit=N`.
  2. **Optional async Redis Stream sink (`AUDIT_REDIS_STREAM_ENABLED=true`):** Dispatches clones over a bounded Tokio `mpsc::channel(AUDIT_CHANNEL_CAPACITY)` via `try_send()`. If the channel is full or closed, the event is immediately dropped and `sink_dropped_total` is incremented.
  3. **Bounded stream length & timeout:** The background worker writes via `XADD {prefix}:audit:events MAXLEN ~ {AUDIT_REDIS_STREAM_MAXLEN} * ...` under `REDIS_EVAL_TIMEOUT_MS`. Write errors or timeouts increment `sink_errors_total` and log at `DEBUG` without crashing the worker or stalling traffic.

### Observability & Mitigation
- **Metrics:** `traffic_governor_audit_ring_evicted_total`, `traffic_governor_audit_sink_dropped_total`, and `traffic_governor_audit_sink_errors_total`.
- **Mitigation:** Increase `AUDIT_CHANNEL_CAPACITY` to absorb short denial bursts; ensure `AUDIT_REDIS_STREAM_MAXLEN` is bounded so Redis memory cannot grow unboundedly; treat non-zero `sink_dropped_total` as an indicator of audit sink lag rather than data-plane failure.

---

## 6. Concurrency Lease TTL Races & Hung Downstream Workers

### Symptoms & Causes
- Downstream AI/webhook workers crash, stall past timeout, or lose connectivity before calling `POST /v1/leases/{id}/release`.
- Multiple workers race concurrently for the last concurrency slot, or a slow worker attempts to release a lease after its TTL has already expired and been reclaimed by another worker.

### Exact Code Behavior
- **Atomic acquire + reclaim (`LEASE_ACQUIRE_LUA`):** Executes atomically inside Redis using a sorted set (`ZSET`, score = `expires_at_ms`, member = `<lease_id>:<cost>`) and a metadata hash (`{prefix}:lease:meta:{lease_id}`):
  1. Uses Redis server `TIME` (avoiding cross-node clock skew between traffic governor replicas).
  2. Reclaims all expired leases atomically via `ZREMRANGEBYSCORE zkey -inf now_ms` before summing active `in_flight` slots, returning `reclaimed` count.
  3. Grants the lease only if `in_flight + cost <= max_concurrency`; otherwise computes exact `retry_after_ms` from the earliest active lease(s) whose expiry will free enough slots.
- **Late release after expiry (`LEASE_RELEASE_LUA`):** If a hung worker wakes up and calls `POST /v1/leases/{id}/release` after expiry, `ZREMRANGEBYSCORE` has already removed (or removes) its member, `ZREM` returns `0`, `meta_key` is deleted, and the API returns `404 Not Found` (`lease_not_found`) without disturbing leases subsequently acquired by healthy workers.
- **Fallback mode (`fail_open`):** When Redis is unavailable, leases fall back to the bounded local `FallbackLeaseManager` using the same TTL reclaim semantics; note that a lease issued in Redis cannot be released in local fallback (and vice versa) until Redis recovers or the TTL naturally expires.

### Observability & Mitigation
- **Metrics:**
  - Rising `traffic_governor_lease_reclaimed_expired_total` indicates downstream workers are hanging/crashing without releasing leases—or `default_lease_ttl_ms` is shorter than p99 worker execution time.
  - Rising `traffic_governor_lease_releases_total{outcome="not_found"}` confirms late/duplicate releases from slow workers.
- **Mitigation:** Set `default_lease_ttl_ms` comfortably above downstream webhook p99 duration (e.g., `2x–3x` expected runtime, capped by the worker's hard HTTP timeout), and enforce idempotency on downstream webhook consumers in case a hung worker finishes after its lease was reclaimed.

---

## 7. Rule Spec Hash Conflicts & Concurrent Config Writes

### Symptoms & Causes
- Two CI/CD pipelines, operators, or multi-region sync jobs concurrently push conflicting edits for the same rule `id` to `POST /v1/rules`, or a stale client retries an outdated rule payload.

### Exact Code Behavior
- `RuleSpec::spec_hash()` computes a deterministic canonical SHA-256 hex digest over all rule parameters (algorithm, failure mode, description, sorted dimensions, key strategy, cost weights, shadow mode, max concurrency, default lease TTL).
- `RuleStore::upsert()` enforces optimistic concurrency control (CAS) under a write lock:
  - **New rule (no `expected_spec_hash`):** Created at `version = 1` -> `201 Created` with `ETag: "<spec_hash>"`.
  - **New rule with `expected_spec_hash`:** Rejected -> `409 Conflict` (`missing_expected_rule`).
  - **Identical `spec_hash` replay:** Idempotent no-op (version unchanged) -> `200 OK` with `ETag: "<spec_hash>"` (safe for retries).
  - **Different `spec_hash` without matching `expected_spec_hash` (body field or `If-Match` header):** Rejected -> `409 Conflict` (`spec_hash_conflict`) containing `existing_spec_hash`, `incoming_spec_hash`, and `expected_spec_hash` in `details`, plus a `rule_conflict` audit event.
  - **Different `spec_hash` with matching `expected_spec_hash` / `If-Match`:** Atomically updates rule, increments `version`, updates `updated_at_ms`, returns `200 OK` with the new `ETag`, and emits `rule_updated`.

### Observability & Mitigation
- **Metrics & Audit:** Watch `traffic_governor_http_requests_total{status="409"}` and `rule_conflict` events in `GET /v1/audit/events`.
- **Mitigation:** Automation clients updating rules should follow a read-modify-write loop: `GET /v1/rules/{id}` (read `ETag` / `spec_hash`) -> send `POST /v1/rules` with `If-Match: "<spec_hash>"` (or `expected_spec_hash`) -> on `409`, re-fetch, reconcile, and retry.
