# Traffic Governor

Headless multi-region AI & webhook traffic governor backend written in Rust.

## Implemented Scope

### Phase 1
- Cargo crate scaffolding (`traffic-governor`), multi-stage `Dockerfile`, `Makefile`, and `docker-compose.yml`
- Non-colliding local ports (`HTTP :8082`, `Redis :6381`)
- Typed, validated environment configuration (`AppConfig`)
- `GET /healthz` endpoint verifying live Redis connectivity with bounded timeouts
- Graceful `SIGTERM` / `SIGINT` shutdown draining in-flight HTTP requests

### Phase 2
- Atomic Redis Lua token-bucket and exact weighted sliding-window quota evaluation (`EVALSHA` with automatic `NOSCRIPT` `SCRIPT LOAD` fallback)
- Bounded LRU in-memory fallback limiter (`FALLBACK_MAX_ENTRIES`, `FALLBACK_CAPACITY_RATIO_PCT`) for degraded `fail_open` execution
- Explicit per-rule and default `fail_open` vs `fail_closed` behavior on Redis failure or timeout
- Rule & quota HTTP API (`POST /v1/rules`, `GET /v1/rules`, `GET /v1/rules/{id}`, `POST /v1/evaluate`) with canonical SHA-256 spec hashing (`201` create, `200` idempotent replay / CAS update, `409` spec hash conflict) and deterministic `429` / `503` responses with `Retry-After` and `X-RateLimit-*` headers

### Phase 3
- Multi-dimensional quota keys and cost weights across `tenant`, `api_key`, `ip`, `route`, and `webhook_event_type` with canonical `composite` vs ordered `first_present` key strategies and deterministic weight combination (`highest_precedence`, `max`, `sum`, `multiply`)
- Atomic concurrency/admission leases (`POST /v1/leases/acquire`, `POST /v1/leases/{id}/release`) with Redis Lua TTL expiry/reclaim and bounded in-memory `fail_open` lease fallback
- Per-rule (`shadow_mode`) and per-request (`shadow` / `dry_run`) evaluation modes returning `200 OK` with `X-Traffic-Governor-Shadow`, `X-Traffic-Governor-Would-Allow`, and `X-Traffic-Governor-Would-Retry-After` headers without enforcing `429` rejections

### Phase 4
- Optional env-configured API-key auth middleware (`AUTH_API_KEYS` / `AUTH_API_KEY`, disabled when unset) using constant-time SHA-256 digest comparison, returning `401 Unauthorized` on missing/invalid keys while keeping `/healthz` exempt
- Non-blocking bounded audit/event emission (in-memory ring buffer + optional bounded Redis Stream `XADD MAXLEN ~` sink with drop/eviction accounting) exposed via `GET /v1/audit/events`
- Consecutive-failure Redis circuit breaker (closed -> open -> half-open -> closed) and bounded in-flight/queue backpressure load shedding (`429`/`503` + `Retry-After`) exposed via `GET /v1/resilience/status`

### Phase 5
- Prometheus metrics endpoint (`GET /metrics`, Text 0.0.4, exempt from backpressure; optional auth via `METRICS_REQUIRE_AUTH`) covering quota decisions, Redis Lua `EVALSHA`/`NOSCRIPT` reloads, fallback activations, concurrency lease acquire/release/reclaim, auth `401`s, audit ring evictions/drops, circuit-breaker state/transitions, backpressure shedding, and HTTP latency histograms
- Structured JSON logging (`LOG_FORMAT=json`) with automatic secret/token redaction (`LogRedactor` scrubbing `AUTH_API_KEYS`, `Bearer` tokens, `X-API-Key`/`Authorization` headers, `redis://`/`rediss://` passwords, and inline secret fields) plus `X-Request-Id` / `X-Correlation-Id` generation and propagation
- Reproducible release benchmark harness (`examples/load_bench.rs`, `make bench`) and measured results in [BENCHMARKS.md](BENCHMARKS.md)
- Operational failure-mode playbook in [FAILURE_MODES.md](FAILURE_MODES.md)

## Ports

| Service | Host Port | Container Port | Notes |
| --- | --- | --- | --- |
| Traffic Governor HTTP | `8082` | `8082` | Avoids collisions with `8080`/`8081` |
| Redis | `6381` | `6379` | Avoids collisions with `6379`/`6380` |

## Quick Start

### Local Development (Redis in Docker, Rust binary on host)

```bash
cp .env.example .env
make up
make run
```

Verify health and Prometheus metrics:

```bash
make health
make metrics
```

### Full Docker Stack (Redis + App)

```bash
make up-app
make health
```

## Verification & Benchmarks

```bash
make check
make test-live
make bench
make docker-build
```

> **Note (macOS paths with `:`):** If this repository lives in a directory whose POSIX path contains `:` (for example, a folder named with `/` in macOS Finder), Cargo cannot join `DYLD_FALLBACK_LIBRARY_PATH` when `target/` is inside that path. `Makefile` automatically sets `CARGO_TARGET_DIR=$HOME/.cache/traffic-governor-target` in that case; if running `cargo` directly, export `CARGO_TARGET_DIR` or rename the parent folder to avoid `:`.
