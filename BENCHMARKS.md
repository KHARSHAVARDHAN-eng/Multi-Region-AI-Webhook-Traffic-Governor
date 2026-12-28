# Benchmarks

Reproducible local load and concurrency benchmark results for **Traffic Governor** (`examples/load_bench.rs`), measuring end-to-end HTTP + middleware + Redis Lua (`EVALSHA`) throughput, tail latency, and error rates.

## Test Environment

| Component | Specification |
| --- | --- |
| CPU | Apple M1 (8 cores) |
| Memory | 8 GiB RAM |
| OS | macOS 15.6.1 (Build 24G90) |
| Rust Toolchain | `rustc 1.98.0 (88d9e12ae 2026-08-18)` (`--release` profile) |
| Redis | `Redis server v=8.10.1` (`malloc=libc`, 64-bit) on `127.0.0.1:6381` (`--save "" --appendonly no`) |
| HTTP Client | `reqwest 0.12` keep-alive pool (`pool_max_idle_per_host=128`) over loopback TCP |
| Server Pipeline | Full Axum router (`TraceLayer`, `request_context_and_metrics`, `enforce_backpressure`, `RedisCircuitBreaker`, `QuotaEngine`, `AuditEmitter`, `MetricsRegistry`), `BP_MAX_IN_FLIGHT=1024`, `BP_MAX_QUEUE_DEPTH=256`, `REDIS_EVAL_TIMEOUT_MS=500` |

> **Note:** Both the Axum server and the async load generator share the same 8-core host and loopback network interface alongside Redis, so measured throughput represents a conservative single-host floor rather than an isolated server-only ceiling.

## How to Reproduce

1. Ensure Redis is listening on `127.0.0.1:6381` (either `make up` via Docker Compose or local `redis-server --port 6381 --save "" --appendonly no`).
2. Run the release benchmark harness:

```bash
make bench
```

Or directly with a custom `REDIS_URL`:

```bash
REDIS_URL=redis://127.0.0.1:6381/0 cargo run --release --example load_bench
```

## Scenarios

1. **`token_bucket_redis_steady`**: 10,000 `POST /v1/evaluate` calls across 64 concurrent workers spread over 256 tenant keys against an atomic Redis Lua token bucket (`capacity=1,000,000`). Measures steady-state `200 OK` throughput.
2. **`token_bucket_redis_hot_key`**: 10,000 `POST /v1/evaluate` calls across 64 concurrent workers contending on a **single hot key** (`capacity=200`, `refill_tokens=50/1000ms`). Measures hot-key atomic serialization, `429 Too Many Requests` + `Retry-After` generation, and audit event emission under heavy denial load.
3. **`sliding_window_multidim_weighted`**: 6,000 `POST /v1/evaluate` calls across 64 concurrent workers over 128 composite keys (`tenant + route + webhook_event_type`) with `highest_precedence` cost weighting and Redis ZSET sliding-window Lua (`ZREMRANGEBYSCORE` + `ZRANGE` + `INCR` + `ZADD`).
4. **`lease_acquire_release_cycle`**: 4,000 full acquire-then-release cycles (`POST /v1/leases/acquire` followed immediately by `POST /v1/leases/{id}/release`, i.e., **8,000 HTTP requests** and **8,000 Redis Lua executions**) across 32 concurrent workers (`max_concurrency=64`, `ttl=5000ms`).
5. **`degraded_fail_open_fallback`**: 10,000 `POST /v1/evaluate` calls across 64 concurrent workers targeting an unreachable Redis port with `failure_mode=fail_open` and the circuit breaker already tripped `Open`, measuring pure local LRU fallback throughput with zero Redis wait time.

Lua scripts are warmed up via `EVALSHA` before timed measurements begin. **Error Rate** counts any transport error or unexpected HTTP status (anything other than `2xx` or expected `429` rate-limit denials).

## Measured Results

Captured via `make bench` on the environment above:

| Scenario | Concurrency | Ops | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | 2xx | 429 | Error Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `token_bucket_redis_steady` | 64 | 10,000 | 23,156.2 | 2.71 | 3.91 | 4.54 | 10.45 | 10,000 | 0 | 0.00% |
| `token_bucket_redis_hot_key` | 64 | 10,000 | 25,856.4 | 2.45 | 3.55 | 4.11 | 6.04 | 219 | 9,781 | 0.00% |
| `sliding_window_multidim_weighted` | 64 | 6,000 | 13,095.6 | 5.12 | 6.55 | 7.13 | 8.21 | 6,000 | 0 | 0.00% |
| `lease_acquire_release_cycle` | 32 | 4,000 | 9,514.0 | 3.34 | 4.32 | 4.86 | 7.07 | 4,000 | 0 | 0.00% |
| `degraded_fail_open_fallback` | 64 | 10,000 | 26,262.9 | 2.37 | 3.63 | 4.44 | 17.08 | 10,000 | 0 | 0.00% |

**Wall-clock elapsed times:** `tb_steady=0.43s`, `tb_hot=0.39s`, `sw_multidim=0.46s`, `lease_cycle=0.42s`, `fallback=0.38s`.

## Analysis & Takeaways

- **O(1) Token Bucket Throughput (`23.2k–25.9k RPS`, p99 `4.1–4.5 ms`):** The Redis Lua token bucket performs a constant number of operations (`HMGET`, integer scaled arithmetic, `HSET`, `PEXPIRE`) over a multiplexed connection. Hot-key contention (`25,856.4 RPS`) is actually slightly faster than distributed keys due to CPU/Redis L1 cache locality and shorter `429` JSON payloads, while enforcing strict atomicity: `capacity=200` + `0.39s * 50 tokens/s ≈ 19` = exactly `219` allowed (`2xx`) and `9,781` denied (`429`) with **zero overspend** and **0.00% unexpected errors**.
- **Exact Weighted Sliding Window (`13.1k RPS`, p99 `7.13 ms`):** Because `SLIDING_WINDOW_LUA` tracks exact per-request cost weights in a Redis `ZSET` (`ZREMRANGEBYSCORE` + `ZRANGE ... WITHSCORES` + `ZADD`), latency scales with active events per key in the rolling window (`~47` active entries per key here), running roughly `~1.8x` slower per call than O(1) token bucket while keeping p99 well under `8 ms`.
- **Concurrency Leases (`9,514 cycles/s` = `19,028 HTTP req/s`, p99 `4.86 ms`/cycle):** Each measured operation performs two sequential HTTP round-trips and two atomic Redis Lua scripts (`acquire` + `release`), averaging `1.67 ms` median latency per individual HTTP request.
- **Open-Circuit `fail_open` Fallback (`26.3k RPS`, p99 `4.44 ms`):** Once the circuit breaker opens, requests completely bypass Redis network I/O and execute against the bounded local LRU fallback without stalling on `REDIS_EVAL_TIMEOUT_MS` (`500 ms`), sustaining higher throughput than live Redis with `0.00%` error rate.
- **Zero-Blocking Telemetry Overhead:** All measurements ran with live Prometheus atomic counters, `LogRedactor`, `X-Request-Id`/`X-Correlation-Id` middleware, and bounded non-blocking `AuditEmitter` (including `9,781` `quota_denied` audit ring evictions during the hot-key run) enabled on every request.
