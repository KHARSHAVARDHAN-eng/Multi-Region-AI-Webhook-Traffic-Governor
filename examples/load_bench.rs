use std::collections::HashMap;
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use traffic_governor::{AppConfig, AppState, LiveRedisProbe, build_router, serve_with_shutdown};

struct ScenarioResult {
    name: &'static str,
    concurrency: usize,
    total_ops: usize,
    elapsed_secs: f64,
    rps: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
    status_2xx: u64,
    status_429: u64,
    status_other: u64,
    transport_errors: u64,
}

impl ScenarioResult {
    fn error_rate_pct(&self) -> f64 {
        let errs = self.status_other + self.transport_errors;
        #[allow(clippy::cast_precision_loss)]
        let total = self.total_ops.max(1) as f64;
        #[allow(clippy::cast_precision_loss)]
        let e = errs as f64;
        (e / total) * 100.0
    }

    fn print_row(&self) {
        println!(
            "| {} | {} | {} | {:.1} | {:.2} | {:.2} | {:.2} | {:.2} | {} | {} | {:.2}% |",
            self.name,
            self.concurrency,
            self.total_ops,
            self.rps,
            self.p50_ms,
            self.p95_ms,
            self.p99_ms,
            self.max_ms,
            self.status_2xx,
            self.status_429,
            self.error_rate_pct()
        );
    }
}

fn percentile_ms(sorted_micros: &[u64], pct: f64) -> f64 {
    if sorted_micros.is_empty() {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)]
    let max_idx = (sorted_micros.len() - 1) as f64;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let idx = ((pct / 100.0) * max_idx).round() as usize;
    #[allow(clippy::cast_precision_loss)]
    let micros = sorted_micros[idx.min(sorted_micros.len() - 1)] as f64;
    micros / 1_000.0
}

async fn start_bench_server(
    redis_url: &str,
    prefix: &str,
    default_failure_mode: &str,
    cb_failure_threshold: &str,
) -> (
    String,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let vars = HashMap::from([
        ("REDIS_URL", redis_url),
        ("REDIS_KEY_PREFIX", prefix),
        ("REDIS_CONNECT_TIMEOUT_MS", "200"),
        ("REDIS_EVAL_TIMEOUT_MS", "500"),
        ("QUOTA_DEFAULT_FAILURE_MODE", default_failure_mode),
        ("CB_FAILURE_THRESHOLD", cb_failure_threshold),
        ("CB_OPEN_DURATION_MS", "30000"),
        ("BP_MAX_IN_FLIGHT", "1024"),
        ("BP_MAX_QUEUE_DEPTH", "256"),
        ("FALLBACK_MAX_ENTRIES", "10000"),
    ]);
    let config = AppConfig::from_map(&vars).expect("valid bench config");
    let probe = Arc::new(LiveRedisProbe::new(&config.redis).expect("valid redis URL"));
    probe.warm_up().await;

    let app = build_router(AppState::from_live_redis(config, probe));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind bench server");
    let addr = listener.local_addr().expect("local addr");

    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(serve_with_shutdown(
        listener,
        app,
        async move {
            let _ = rx.await;
        },
        Duration::from_secs(5),
    ));

    (format!("http://{addr}"), tx, handle)
}

async fn run_eval_scenario(
    name: &'static str,
    client: &reqwest::Client,
    base: &str,
    concurrency: usize,
    total_ops: usize,
    payload_fn: Arc<dyn Fn(usize) -> Value + Send + Sync>,
) -> ScenarioResult {
    let ok_2xx = Arc::new(AtomicU64::new(0));
    let hit_429 = Arc::new(AtomicU64::new(0));
    let other_status = Arc::new(AtomicU64::new(0));
    let transport_errs = Arc::new(AtomicU64::new(0));
    let cursor = Arc::new(AtomicU64::new(0));

    let started = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);

    for _ in 0..concurrency {
        let c = client.clone();
        let url = format!("{base}/v1/evaluate");
        let pf = Arc::clone(&payload_fn);
        let ok_2xx = Arc::clone(&ok_2xx);
        let hit_429 = Arc::clone(&hit_429);
        let other_status = Arc::clone(&other_status);
        let transport_errs = Arc::clone(&transport_errs);
        let cursor = Arc::clone(&cursor);

        handles.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(total_ops / concurrency.max(1) + 4);
            loop {
                let idx =
                    usize::try_from(cursor.fetch_add(1, Ordering::Relaxed)).unwrap_or(usize::MAX);
                if idx >= total_ops {
                    break;
                }
                let payload = pf(idx);
                let t0 = Instant::now();
                match c.post(&url).json(&payload).send().await {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        let _ = resp.bytes().await;
                        let us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                        lats.push(us);
                        match code {
                            200..=299 => ok_2xx.fetch_add(1, Ordering::Relaxed),
                            429 => hit_429.fetch_add(1, Ordering::Relaxed),
                            _ => other_status.fetch_add(1, Ordering::Relaxed),
                        };
                    }
                    Err(_) => {
                        transport_errs.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            lats
        }));
    }

    let mut all_lats = Vec::with_capacity(total_ops);
    for h in handles {
        all_lats.extend(h.await.expect("worker join"));
    }
    let elapsed_secs = started.elapsed().as_secs_f64().max(0.000_001);
    all_lats.sort_unstable();

    #[allow(clippy::cast_precision_loss)]
    let rps = (total_ops as f64) / elapsed_secs;
    ScenarioResult {
        name,
        concurrency,
        total_ops,
        elapsed_secs,
        rps,
        p50_ms: percentile_ms(&all_lats, 50.0),
        p95_ms: percentile_ms(&all_lats, 95.0),
        p99_ms: percentile_ms(&all_lats, 99.0),
        max_ms: percentile_ms(&all_lats, 100.0),
        status_2xx: ok_2xx.load(Ordering::Relaxed),
        status_429: hit_429.load(Ordering::Relaxed),
        status_other: other_status.load(Ordering::Relaxed),
        transport_errors: transport_errs.load(Ordering::Relaxed),
    }
}

async fn run_lease_cycle_scenario(
    client: &reqwest::Client,
    base: &str,
    concurrency: usize,
    total_cycles: usize,
) -> ScenarioResult {
    let ok_2xx = Arc::new(AtomicU64::new(0));
    let hit_429 = Arc::new(AtomicU64::new(0));
    let other_status = Arc::new(AtomicU64::new(0));
    let transport_errs = Arc::new(AtomicU64::new(0));
    let cursor = Arc::new(AtomicU64::new(0));

    let started = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);

    for _ in 0..concurrency {
        let c = client.clone();
        let acq_url = format!("{base}/v1/leases/acquire");
        let base_owned = base.to_owned();
        let ok_2xx = Arc::clone(&ok_2xx);
        let hit_429 = Arc::clone(&hit_429);
        let other_status = Arc::clone(&other_status);
        let transport_errs = Arc::clone(&transport_errs);
        let cursor = Arc::clone(&cursor);

        handles.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(total_cycles / concurrency.max(1) + 4);
            loop {
                let idx =
                    usize::try_from(cursor.fetch_add(1, Ordering::Relaxed)).unwrap_or(usize::MAX);
                if idx >= total_cycles {
                    break;
                }
                let subject = format!("pool-{}", idx % 16);
                let t0 = Instant::now();
                match c
                    .post(&acq_url)
                    .json(&json!({ "rule_id": "bench-lease", "subject": subject, "ttl_ms": 5000 }))
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        let body: Value = resp.json().await.unwrap_or_default();
                        if (200..=299).contains(&code)
                            && let Some(id) = body["lease_id"].as_str()
                        {
                            let rel_url = format!("{base_owned}/v1/leases/{id}/release");
                            let _ = c.post(&rel_url).send().await;
                            ok_2xx.fetch_add(1, Ordering::Relaxed);
                        } else if code == 429 {
                            hit_429.fetch_add(1, Ordering::Relaxed);
                        } else {
                            other_status.fetch_add(1, Ordering::Relaxed);
                        }
                        let us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                        lats.push(us);
                    }
                    Err(_) => {
                        transport_errs.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            lats
        }));
    }

    let mut all_lats = Vec::with_capacity(total_cycles);
    for h in handles {
        all_lats.extend(h.await.expect("lease worker join"));
    }
    let elapsed_secs = started.elapsed().as_secs_f64().max(0.000_001);
    all_lats.sort_unstable();

    #[allow(clippy::cast_precision_loss)]
    let rps = (total_cycles as f64) / elapsed_secs;
    ScenarioResult {
        name: "lease_acquire_release_cycle",
        concurrency,
        total_ops: total_cycles,
        elapsed_secs,
        rps,
        p50_ms: percentile_ms(&all_lats, 50.0),
        p95_ms: percentile_ms(&all_lats, 95.0),
        p99_ms: percentile_ms(&all_lats, 99.0),
        max_ms: percentile_ms(&all_lats, 100.0),
        status_2xx: ok_2xx.load(Ordering::Relaxed),
        status_429: hit_429.load(Ordering::Relaxed),
        status_other: other_status.load(Ordering::Relaxed),
        transport_errors: transport_errs.load(Ordering::Relaxed),
    }
}

async fn seed_and_warmup_live_rules(client: &reqwest::Client, base: &str) {
    for rule in [
        json!({
            "id": "bench-tb-steady",
            "algorithm": { "type": "token_bucket", "capacity": 1_000_000, "refill_tokens": 100_000, "refill_interval_ms": 1000 }
        }),
        json!({
            "id": "bench-tb-hot",
            "algorithm": { "type": "token_bucket", "capacity": 200, "refill_tokens": 50, "refill_interval_ms": 1000 }
        }),
        json!({
            "id": "bench-sw-multidim",
            "algorithm": { "type": "sliding_window", "limit": 10_000, "window_ms": 1000 },
            "dimensions": ["tenant", "route", "webhook_event_type"],
            "key_strategy": "composite",
            "cost_weights": {
                "route": { "/v1/ai/completions": 2 },
                "webhook_event_type": { "ai.token.usage": 3 },
                "combination": "highest_precedence"
            }
        }),
        json!({
            "id": "bench-lease",
            "algorithm": { "type": "token_bucket", "capacity": 100_000, "refill_tokens": 10_000, "refill_interval_ms": 1000 },
            "max_concurrency": 64,
            "default_lease_ttl_ms": 5000
        }),
    ] {
        let st = client
            .post(format!("{base}/v1/rules"))
            .json(&rule)
            .send()
            .await
            .expect("seed rule")
            .status();
        assert_eq!(st, reqwest::StatusCode::CREATED);
    }

    // Warm up Lua scripts before measuring.
    for (rule_id, payload) in [
        (
            "bench-tb-steady",
            json!({ "rule_id": "bench-tb-steady", "subject": "warmup" }),
        ),
        (
            "bench-sw-multidim",
            json!({
                "rule_id": "bench-sw-multidim",
                "dimensions": { "tenant": "warmup", "route": "/v1/ai/completions", "webhook_event_type": "ai.token.usage" }
            }),
        ),
    ] {
        let resp = client
            .post(format!("{base}/v1/evaluate"))
            .json(&payload)
            .send()
            .await
            .unwrap_or_else(|e| panic!("warmup {rule_id} failed: {e}"));
        assert!(resp.status().is_success(), "warmup {rule_id} non-200");
    }
}

async fn run_fallback_benchmark(client: &reqwest::Client, prefix: &str) -> ScenarioResult {
    let closed_port = StdTcpListener::bind("127.0.0.1:0")
        .expect("ephemeral port")
        .local_addr()
        .expect("addr")
        .port();
    let bad_redis = format!("redis://127.0.0.1:{closed_port}/0");
    let (fb_base, fb_tx, fb_server) =
        start_bench_server(&bad_redis, prefix, "fail_open", "2").await;

    assert_eq!(
        client
            .post(format!("{fb_base}/v1/rules"))
            .json(&json!({
                "id": "bench-fallback-open",
                "algorithm": { "type": "token_bucket", "capacity": 1_000_000, "refill_tokens": 100_000, "refill_interval_ms": 1000 },
                "failure_mode": "fail_open"
            }))
            .send()
            .await
            .expect("seed fallback rule")
            .status(),
        reqwest::StatusCode::CREATED
    );

    // Trip circuit breaker Open before measuring pure fallback steady-state throughput.
    for _ in 0..3 {
        let _ = client
            .post(format!("{fb_base}/v1/evaluate"))
            .json(&json!({ "rule_id": "bench-fallback-open", "subject": "trip" }))
            .send()
            .await;
    }

    let result = run_eval_scenario(
        "degraded_fail_open_fallback",
        client,
        &fb_base,
        64,
        10_000,
        Arc::new(|i| json!({ "rule_id": "bench-fallback-open", "subject": format!("tenant-{}", i % 256), "cost": 1 })),
    )
    .await;

    let _ = fb_tx.send(());
    fb_server
        .await
        .expect("join fallback server")
        .expect("shutdown");

    result
}

#[tokio::main]
async fn main() {
    let redis_url =
        std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6381/0".to_owned());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let prefix = format!("tg_bench_{nanos}");

    let (base, tx, server) = start_bench_server(&redis_url, &prefix, "fail_closed", "5").await;
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(128)
        .build()
        .expect("reqwest client");

    seed_and_warmup_live_rules(&client, &base).await;

    println!(
        "| Scenario | Concurrency | Ops | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | 2xx | 429 | Error Rate |"
    );
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");

    let r1 = run_eval_scenario(
        "token_bucket_redis_steady",
        &client,
        &base,
        64,
        10_000,
        Arc::new(|i| json!({ "rule_id": "bench-tb-steady", "subject": format!("tenant-{}", i % 256), "cost": 1 })),
    )
    .await;
    r1.print_row();

    let r2 = run_eval_scenario(
        "token_bucket_redis_hot_key",
        &client,
        &base,
        64,
        10_000,
        Arc::new(|_| json!({ "rule_id": "bench-tb-hot", "subject": "single-hot-key", "cost": 1 })),
    )
    .await;
    r2.print_row();

    let r3 = run_eval_scenario(
        "sliding_window_multidim_weighted",
        &client,
        &base,
        64,
        6_000,
        Arc::new(|i| {
            json!({
                "rule_id": "bench-sw-multidim",
                "dimensions": {
                    "tenant": format!("org-{}", i % 128),
                    "route": "/v1/ai/completions",
                    "webhook_event_type": "ai.token.usage"
                },
                "cost": 1
            })
        }),
    )
    .await;
    r3.print_row();

    let r4 = run_lease_cycle_scenario(&client, &base, 32, 4_000).await;
    r4.print_row();

    let _ = tx.send(());
    server.await.expect("join live server").expect("shutdown");

    let r5 = run_fallback_benchmark(&client, &prefix).await;
    r5.print_row();

    println!(
        "\nElapsed: tb_steady={:.2}s, tb_hot={:.2}s, sw_multidim={:.2}s, lease_cycle={:.2}s, fallback={:.2}s",
        r1.elapsed_secs, r2.elapsed_secs, r3.elapsed_secs, r4.elapsed_secs, r5.elapsed_secs
    );
}
