# Multi-Region AI & Webhook Traffic Governor

A headless, high-throughput Rust backend for multi-region AI API and webhook traffic governance—combining atomic Redis Lua rate limiting, multi-dimensional weighted quotas, TTL-reclaimed concurrency leases, shadow/dry-run evaluation, circuit-breaking failover, bounded backpressure shedding, non-blocking audit emission, Prometheus metrics, and redacted structured JSON logging.

## Key Capabilities

- **Atomic Redis Lua Quota Engine:** Exact scaled-integer **Token Bucket** and exact weighted **Sliding Window** (`ZSET`) evaluated atomically via `EVALSHA` with automatic `NOSCRIPT` `SCRIPT LOAD` recovery.
- **Multi-Dimensional Keys & Cost Weights:** Canonical `composite` and ordered `first_present` bucket resolution across `tenant`, `api_key`, `ip`, `route`, and `webhook_event_type` with deterministic weight combination (`highest_precedence`, `max`, `sum`, `multiply`).
- **Concurrency & Admission Leases:** Atomic acquire/release (`POST /v1/leases/acquire`, `POST /v1/leases/{id}/release`) backed by Redis server `TIME` and `ZREMRANGEBYSCORE` TTL reclaim so hung downstream AI/webhook workers cannot exhaust slots.
- **Shadow / Dry-Run Mode:** Per-rule (`shadow_mode`) and per-request (`shadow` / `dry_run`) evaluation returning full decision telemetry and `X-Traffic-Governor-Would-*` headers without enforcing `429` rejections.
- **Deterministic Failover & Resilience:** Explicit per-rule/default `fail_open` (bounded local LRU fallback scaled by `FALLBACK_CAPACITY_RATIO_PCT`) vs `fail_closed` (`503`), consecutive-failure Redis circuit breaker (`closed -> open -> half_open -> closed`), and bounded in-flight/queue backpressure load shedding (`503`/`429` + `Retry-After`).
- **Security & Observability:** Optional constant-time multi-key API auth (`AUTH_API_KEYS`), strictly non-blocking bounded audit ring + optional Redis Stream (`XADD MAXLEN ~`), Prometheus `GET /metrics` (Text 0.0.4), `X-Request-Id`/`X-Correlation-Id` propagation, and automatic secret redaction in JSON logs.

---

## System Architecture

### Component Topology

```mermaid
flowchart LR
    Clients["AI Gateways / Webhook Workers"] -->|HTTP :8082| MW["Trace + Correlation ID + Metrics MW"]

    MW --> Health["GET /healthz"]
    MW --> Metrics["GET /metrics (optional auth)"]
    MW --> Auth["API-Key Auth MW (constant-time SHA-256)"]

    Auth --> BP["Backpressure Controller (Semaphore + Bounded Queue)"]
    BP --> API["/v1/* Control & Data Plane"]

    API --> Rules["RuleStore (Canonical SHA-256 CAS)"]
    API --> Engine["Quota & Lease Engine (Dimensions + Weights + Shadow)"]
    API --> AuditAPI["GET /v1/audit/events"]
    API --> ResAPI["GET /v1/resilience/status"]

    Engine --> CB["RedisCircuitBreaker (Closed / Open / Half-Open)"]
    CB -->|Healthy / Probe| RedisLua["Redis Lua EVALSHA + NOSCRIPT Reload (:6381)"]
    CB -->|Open / Timeout / Error| Fallback["Degraded Path: fail_open LRU or fail_closed 503"]

    API -.->|Non-blocking emit| Audit["AuditEmitter (Bounded Ring + Optional Redis Stream)"]
    MW -.-> Logs["RedactingMakeWriter (JSON Logs)"]
    MW -.-> Prom["MetricsRegistry (Lock-Free Atomics)"]
```

```text
                       +--------------------------------------------------------------+
                       |             Traffic Governor (Rust / Axum :8082)             |
                       |                                                              |
  Clients / Workers -->| Trace -> Request/Correlation ID -> Metrics -> Redacted Logs  |
                       |    |                 |                         |             |
                       |    v                 v                         v             |
                       | /healthz          /metrics              API-Key Auth MW      |
                       | (exempt)    (exempt from BP)                   |             |
                       |                                                v             |
                       |                                     Backpressure Controller  |
                       |                                     (in-flight + wait queue) |
                       |                                                |             |
                       |                        +-----------------------+--------+    |
                       |                        v                                v    |
                       |             RuleStore (SHA-256 CAS)       Quota & Lease Eng. |
                       |                                           (Dims/Weights/Dry) |
                       |                                                         |    |
                       |                                                         v    |
                       |   AuditEmitter <---(non-blocking)--- RedisCircuitBreaker     |
                       |   (Ring + XADD)                       /                \     |
                       +--------------------------------------/------------------\----+
                                                             v                    v
                                                 Redis (:6381) Lua        Local Degraded Path
                                                 EVALSHA / NOSCRIPT       fail_open LRU  | 503
```

### Request Evaluation & Failover Flow

```mermaid
flowchart TD
    Req["POST /v1/evaluate or /v1/leases/acquire"] --> Ctx["Assign X-Request-Id & X-Correlation-Id"]
    Ctx --> AuthCheck{"AUTH_API_KEYS set?"}
    AuthCheck -->|Yes & invalid| R401["401 Unauthorized + auth_denied audit/metric"]
    AuthCheck -->|No or valid| BPCheck{"Backpressure admit?"}

    BPCheck -->|Queue full / timeout| Shed["503 or 429 + Retry-After + backpressure_shed"]
    BPCheck -->|Admitted| Resolve["Lookup Rule + Resolve Multi-Dim Key & Cost Weight"]

    Resolve --> CBCheck{"Circuit Breaker try_acquire()"}
    CBCheck -->|Closed or Half-Open probe| Lua["Redis EVALSHA (auto SCRIPT LOAD on NOSCRIPT)"]
    CBCheck -->|Open or probe cap reached| Degraded["Degraded Mode (record fallback_activations)"]

    Lua -->|Success| CBSuccess["Circuit record_success()"]
    Lua -->|Timeout / IO Error| CBFail["Reset conn + Circuit record_failure()"]
    CBFail --> Degraded

    Degraded --> Mode{"Rule effective_failure_mode"}
    Mode -->|fail_open| LRU["Bounded Local LRU Limiter / Lease Manager"]
    Mode -->|fail_closed| FailClosed["Decision: denied (source=fail_closed)"]

    CBSuccess --> ShadowCheck{"shadow_mode or shadow/dry_run?"}
    LRU --> ShadowCheck
    FailClosed --> ShadowCheck

    ShadowCheck -->|Yes| R200Shadow["200 OK + X-Traffic-Governor-Shadow: true + Would-Allow"]
    ShadowCheck -->|No & Allowed| R200["200 OK + X-RateLimit-* / X-Lease-*"]
    ShadowCheck -->|No & Denied fail_closed| R503["503 Service Unavailable + Retry-After"]
    ShadowCheck -->|No & Denied quota/lease| R429["429 Too Many Requests + Retry-After"]
```

---

## HTTP API Reference

| Method & Path | Auth | Backpressure | Purpose & Key Semantics |
| --- | --- | --- | --- |
| `GET /healthz` | Exempt | Exempt | Liveness & Redis `PING` probe (`200` healthy / `503` degraded) |
| `GET /metrics` | Optional (`METRICS_REQUIRE_AUTH`) | Exempt | Prometheus Text 0.0.4 metrics scrape |
| `POST /v1/rules` | Enforced when enabled | Enforced | Create (`201`), idempotent replay (`200`), CAS update via `If-Match` or `expected_spec_hash` (`200`), or conflict (`409` `spec_hash_conflict` / `missing_expected_rule`); returns `ETag: "<spec_hash>"` |
| `GET /v1/rules` | Enforced when enabled | Enforced | List all registered rules |
| `GET /v1/rules/{id}` | Enforced when enabled | Enforced | Fetch a rule by ID (`200` with `ETag` or `404`) |
| `POST /v1/evaluate` | Enforced when enabled | Enforced | Atomic quota check (`200` allowed/shadow, `429` rate limited, `503` `fail_closed`) with `X-RateLimit-*`, `Retry-After`, and `X-Traffic-Governor-*` headers |
| `POST /v1/leases/acquire` | Enforced when enabled | Enforced | Atomic concurrency lease acquisition with TTL reclaim (`200` acquired/shadow, `429` capacity full, `503` `fail_closed`) with `X-Concurrency-*` and `X-Lease-*` headers |
| `POST /v1/leases/{id}/release` | Enforced when enabled | Enforced | Release an active lease (`200` released or `404` `lease_not_found` if already expired/reclaimed) |
| `GET /v1/audit/events` | Enforced when enabled | Enforced | Query bounded in-memory audit ring (`?limit=1..1000`) plus eviction/drop/sink stats |
| `GET /v1/resilience/status` | Enforced when enabled | Enforced | Live snapshot of circuit breaker state, backpressure occupancy/shed counts, and audit stats |

All responses echo `X-Request-Id` and `X-Correlation-Id`.

---

## Ports

| Service | Host Port | Container Port | Notes |
| --- | --- | --- | --- |
| Traffic Governor HTTP | `8082` | `8082` | Avoids collisions with `8080`/`8081` |
| Redis | `6381` | `6379` | Avoids collisions with `6379`/`6380` |

---

## Benchmark Summary

Measured locally with `make bench` (`examples/load_bench.rs`, `--release`) on **Apple M1 (8 cores, 8 GiB RAM, macOS 15.6.1)**, `rustc 1.98.0`, and **Redis 8.10.1** on `127.0.0.1:6381` (full methodology and analysis in [BENCHMARKS.md](BENCHMARKS.md)):

| Scenario | Concurrency | Ops | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Error Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `token_bucket_redis_steady` | 64 | 10,000 | 23,156.2 | 2.71 | 3.91 | 4.54 | 0.00% |
| `token_bucket_redis_hot_key` | 64 | 10,000 | 25,856.4 | 2.45 | 3.55 | 4.11 | 0.00% |
| `sliding_window_multidim_weighted` | 64 | 6,000 | 13,095.6 | 5.12 | 6.55 | 7.13 | 0.00% |
| `lease_acquire_release_cycle` | 32 | 4,000 | 9,514.0 | 3.34 | 4.32 | 4.86 | 0.00% |
| `degraded_fail_open_fallback` | 64 | 10,000 | 26,262.9 | 2.37 | 3.63 | 4.44 | 0.00% |

---

## Configuration (Environment Variables)

All variables are validated at startup in `src/config.rs` and documented with defaults in [.env.example](.env.example):

| Variable | Default | Valid Range / Values | Purpose |
| --- | --- | --- | --- |
| `APP_HOST` | `0.0.0.0` | Non-empty host | HTTP bind address |
| `APP_PORT` | `8082` | `1..=65535` | HTTP listen port |
| `APP_REGION` | `us-east-1` | `[A-Za-z0-9_-]` | Region tag attached to health & audit events |
| `APP_INSTANCE_ID` | `traffic-governor-local` | `[A-Za-z0-9_.-]` | Replica identifier attached to health & audit events |
| `APP_ENV` | `development` | `development`, `staging`, `production` | Deployment environment label |
| `SHUTDOWN_TIMEOUT_SECS` | `15` | `1..=300` | Graceful `SIGTERM`/`SIGINT` drain deadline |
| `REDIS_HOST_PORT` | `6381` | Port (Compose/Makefile) | Host port mapped to Redis container `:6379` |
| `REDIS_URL` | `redis://127.0.0.1:6381/0` | `redis://` or `rediss://` | Redis endpoint (credentials auto-redacted in logs/Debug) |
| `REDIS_CONNECT_TIMEOUT_MS` | `2000` | `1..=60000` | Redis initial connection timeout |
| `REDIS_HEALTHCHECK_TIMEOUT_MS` | `1000` | `1..=30000` | `GET /healthz` `PING` timeout |
| `REDIS_EVAL_TIMEOUT_MS` | `250` | `10..=30000` | Per-call Redis Lua / Stream write timeout |
| `REDIS_KEY_PREFIX` | `tg` | `[A-Za-z0-9_:-]` | Namespace prefix for quota, lease, and audit keys |
| `QUOTA_DEFAULT_FAILURE_MODE` | `fail_closed` | `fail_closed`, `fail_open` | Fallback policy when rule omits `failure_mode` |
| `FALLBACK_MAX_ENTRIES` | `10000` | `1..=1000000` | Strict LRU cap for local in-memory fallback limiter |
| `FALLBACK_CAPACITY_RATIO_PCT` | `100` | `1..=100` | Per-node capacity scaling (%) during `fail_open` fallback |
| `AUTH_API_KEYS` (`AUTH_API_KEY`) | *(unset)* | Comma-separated keys (`1..=256` chars) | Enables constant-time API-key auth (`X-API-Key` or `Bearer`) |
| `AUDIT_RING_CAPACITY` | `1024` | `1..=100000` | Bounded in-memory audit ring size |
| `AUDIT_CHANNEL_CAPACITY` | `1024` | `1..=100000` | Bounded non-blocking async channel to Redis Stream sink |
| `AUDIT_REDIS_STREAM_ENABLED` | `false` | `true`/`false`/`1`/`0` | Enables async `XADD {prefix}:audit:events` persistence |
| `AUDIT_REDIS_STREAM_MAXLEN` | `10000` | `10..=1000000` | Approximate `MAXLEN ~` cap on Redis audit stream |
| `CB_FAILURE_THRESHOLD` | `5` | `1..=1000` | Consecutive Redis failures to trip breaker `Closed -> Open` |
| `CB_OPEN_DURATION_MS` | `5000` | `50..=300000` | Cooldown before transitioning `Open -> Half-Open` |
| `CB_HALF_OPEN_MAX_PROBES` | `1` | `1..=100` | Max concurrent Redis probes allowed in `Half-Open` |
| `CB_HALF_OPEN_SUCCESS_THRESHOLD` | `2` | `1..=100` | Consecutive successful probes to close breaker |
| `BP_MAX_IN_FLIGHT` | `256` | `1..=100000` | Max concurrent `/v1/*` handlers executing |
| `BP_MAX_QUEUE_DEPTH` | `64` | `0..=100000` | Max queued `/v1/*` requests waiting for a slot |
| `BP_QUEUE_TIMEOUT_MS` | `200` | `1..=60000` | Max queue wait before shedding (`queue_timeout`) |
| `BP_SHED_STATUS` | `503` | `503`, `429` | HTTP status returned when shedding load |
| `RUST_LOG` (`LOG_LEVEL`) | `info,traffic_governor=debug` | `tracing` filter directive | Structured log verbosity |
| `LOG_FORMAT` | `pretty` | `pretty`, `json` | Compact console vs redacted JSON log output |
| `METRICS_REQUIRE_AUTH` | `false` | `true`/`false`/`1`/`0` | Requires API key on `GET /metrics` when auth is enabled |

---

## Quick Start & CLI Targets

### Local Development (Redis on `:6381`, Rust binary on `:8082`)

```bash
cp .env.example .env
make up          # Start Redis on host port 6381 via Docker Compose
make run         # Run traffic-governor on 0.0.0.0:8082
```

Verify liveness and Prometheus metrics:

```bash
make health      # GET http://127.0.0.1:8082/healthz
make metrics     # GET http://127.0.0.1:8082/metrics
```

### Full Docker Stack (Redis + Multi-Stage App Container)

```bash
make up-app
make health
make logs
make down
```

### Verification & Benchmarks

```bash
make check       # cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
make test-live   # All unit, integration, and live Redis tests against 127.0.0.1:6381
make bench       # Release load/concurrency benchmark harness against 127.0.0.1:6381
make docker-build
```

> **Note (macOS paths with `:`):** If this repository lives in a directory whose POSIX path contains `:` (for example, a folder named with `/` in macOS Finder), Cargo cannot join `DYLD_FALLBACK_LIBRARY_PATH` when `target/` is inside that path. `Makefile` automatically sets `CARGO_TARGET_DIR=$HOME/.cache/traffic-governor-target` in that case; if invoking `cargo` directly, export `CARGO_TARGET_DIR` outside the colon path.

---

## Documentation

- [BENCHMARKS.md](BENCHMARKS.md) — Hardware specs, load harness methodology, measured RPS/latency percentiles, and contention analysis.
- [FAILURE_MODES.md](FAILURE_MODES.md) — Operational playbook covering Redis outages/timeouts, `NOSCRIPT` flushes, circuit-breaker thrashing, backpressure saturation, audit drops, lease TTL races, and rule spec conflicts.
