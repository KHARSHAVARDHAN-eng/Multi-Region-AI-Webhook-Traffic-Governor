# Traffic Governor

Headless multi-region AI & webhook traffic governor backend written in Rust.

## Phase 1 Scope

- Cargo crate scaffolding (`traffic-governor`), multi-stage `Dockerfile`, `Makefile`, and `docker-compose.yml`
- Non-colliding local ports (`HTTP :8082`, `Redis :6381`)
- Typed, validated environment configuration (`AppConfig`)
- `GET /healthz` endpoint verifying live Redis connectivity with bounded timeouts
- Graceful `SIGTERM` / `SIGINT` shutdown draining in-flight HTTP requests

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

Verify health:

```bash
make health
```

### Full Docker Stack (Redis + App)

```bash
make up-app
make health
```

## Verification

```bash
make check
make docker-build
```

> **Note (macOS paths with `:`):** If this repository lives in a directory whose POSIX path contains `:` (for example, a folder named with `/` in macOS Finder), Cargo cannot join `DYLD_FALLBACK_LIBRARY_PATH` when `target/` is inside that path. `Makefile` automatically sets `CARGO_TARGET_DIR=$HOME/.cache/traffic-governor-target` in that case; if running `cargo` directly, export `CARGO_TARGET_DIR` or rename the parent folder to avoid `:`.
