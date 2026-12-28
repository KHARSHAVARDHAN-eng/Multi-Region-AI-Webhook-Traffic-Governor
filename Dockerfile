# syntax=docker/dockerfile:1

# --- Stage 1: Dependency caching & release build ---
FROM rust:1-slim-bookworm AS builder

WORKDIR /app

# Install minimal build dependencies (pkg-config/ca-certificates for crates)
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Pre-build dependencies using stub targets for optimal Docker layer caching
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo "pub fn _stub() {}" > src/lib.rs \
    && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/traffic-governor target/release/deps/traffic_governor* target/release/deps/libtraffic_governor*

# Build actual application binary
COPY src ./src
RUN rm -rf target/release/.fingerprint/traffic-governor-* target/release/traffic-governor target/release/deps/traffic_governor* target/release/deps/libtraffic_governor* \
    && touch src/lib.rs src/main.rs \
    && cargo build --release --locked --bin traffic-governor \
    && strip target/release/traffic-governor

# --- Stage 2: Minimal runtime image ---
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin appuser

WORKDIR /app

COPY --from=builder --chown=appuser:appuser /app/target/release/traffic-governor /usr/local/bin/traffic-governor

ENV APP_HOST=0.0.0.0 \
    APP_PORT=8082 \
    RUST_LOG=info,traffic_governor=info \
    LOG_FORMAT=json

EXPOSE 8082

USER appuser

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${APP_PORT:-8082}/healthz" >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/traffic-governor"]
