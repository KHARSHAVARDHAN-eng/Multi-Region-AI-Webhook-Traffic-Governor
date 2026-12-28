SHELL := /bin/sh

APP_PORT ?= 8082
REDIS_HOST_PORT ?= 6381
IMAGE_TAG ?= traffic-governor:local

# macOS paths containing ':' (e.g. Finder '/' in folder names) break Cargo's
# DYLD_FALLBACK_LIBRARY_PATH joining when target/ lives inside the repo path.
ifneq (,$(findstring :,$(CURDIR)))
export CARGO_TARGET_DIR ?= $(HOME)/.cache/traffic-governor-target
endif

.PHONY: help fmt fmt-check clippy test test-live bench check build run docker-build up up-app down logs health metrics

help: ## Show available targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-16s %s\n", $$1, $$2}'

fmt: ## Format Rust sources
	cargo fmt --all

fmt-check: ## Check Rust formatting
	cargo fmt --all -- --check

clippy: ## Run Clippy lints across all targets
	cargo clippy --all-targets -- -D warnings

test: ## Run unit and integration tests
	cargo test

test-live: ## Run all tests including live Redis integration tests
	LIVE_REDIS_TESTS=1 REDIS_URL=$${REDIS_URL:-redis://127.0.0.1:$(REDIS_HOST_PORT)/0} cargo test -- --include-ignored

bench: ## Run release load/concurrency benchmark harness against live Redis
	REDIS_URL=$${REDIS_URL:-redis://127.0.0.1:$(REDIS_HOST_PORT)/0} cargo run --release --example load_bench

check: fmt-check clippy test ## Run format check, clippy, and tests

build: ## Build release binary locally
	cargo build --release

run: ## Run the service locally
	cargo run

docker-build: ## Build multi-stage Docker image
	docker build -t $(IMAGE_TAG) .

up: ## Start Redis via Docker Compose
	docker compose up -d redis

up-app: ## Start Redis and Traffic Governor app via Docker Compose
	docker compose --profile app up -d --build

down: ## Stop Docker Compose stack
	docker compose --profile app down

logs: ## Tail Docker Compose logs
	docker compose --profile app logs -f

health: ## Smoke-check GET /healthz
	curl -i -fsS "http://127.0.0.1:$(APP_PORT)/healthz"

metrics: ## Fetch Prometheus metrics from GET /metrics
	curl -fsS "http://127.0.0.1:$(APP_PORT)/metrics"
