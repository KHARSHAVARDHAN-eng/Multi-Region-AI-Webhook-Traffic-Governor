use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_TYPE, ETAG, IF_MATCH, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::audit::AuditStats;
use crate::metrics::PROMETHEUS_CONTENT_TYPE;
use crate::quota::{
    AcquireLeaseRequest, DecisionSource, EvaluateRequest, QuotaError, RuleStoreError,
    UpsertRuleRequest,
};
use crate::resilience::{BackpressureSnapshot, CircuitBreakerSnapshot};
use crate::server::AppState;

static HEADER_RATELIMIT_LIMIT: HeaderName = HeaderName::from_static("x-ratelimit-limit");
static HEADER_RATELIMIT_REMAINING: HeaderName = HeaderName::from_static("x-ratelimit-remaining");
static HEADER_RATELIMIT_RESET: HeaderName = HeaderName::from_static("x-ratelimit-reset");
static HEADER_RATELIMIT_POLICY: HeaderName = HeaderName::from_static("x-ratelimit-policy");

static HEADER_CONCURRENCY_LIMIT: HeaderName = HeaderName::from_static("x-concurrency-limit");
static HEADER_CONCURRENCY_INFLIGHT: HeaderName = HeaderName::from_static("x-concurrency-inflight");
static HEADER_CONCURRENCY_REMAINING: HeaderName =
    HeaderName::from_static("x-concurrency-remaining");
static HEADER_LEASE_ID: HeaderName = HeaderName::from_static("x-lease-id");
static HEADER_LEASE_EXPIRES_AT: HeaderName = HeaderName::from_static("x-lease-expires-at");

static HEADER_GOVERNOR_SOURCE: HeaderName = HeaderName::from_static("x-traffic-governor-source");
static HEADER_GOVERNOR_DEGRADED: HeaderName =
    HeaderName::from_static("x-traffic-governor-degraded");
static HEADER_GOVERNOR_SHADOW: HeaderName = HeaderName::from_static("x-traffic-governor-shadow");
static HEADER_GOVERNOR_ENFORCED: HeaderName =
    HeaderName::from_static("x-traffic-governor-enforced");
static HEADER_GOVERNOR_WOULD_ALLOW: HeaderName =
    HeaderName::from_static("x-traffic-governor-would-allow");
static HEADER_GOVERNOR_WOULD_RETRY_AFTER: HeaderName =
    HeaderName::from_static("x-traffic-governor-would-retry-after");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    pub error: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

pub async fn upsert_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut payload): Json<UpsertRuleRequest>,
) -> Response {
    if payload.expected_spec_hash.is_none()
        && let Some(raw_if_match) = headers.get(IF_MATCH).and_then(|v| v.to_str().ok())
    {
        let cleaned = raw_if_match.trim().trim_matches('"').trim();
        if !cleaned.is_empty() {
            payload.expected_spec_hash = Some(cleaned.to_owned());
        }
    }

    match state.quota.upsert_rule(payload) {
        Ok(resp) => {
            let status = if resp.created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            let mut out_headers = HeaderMap::new();
            if let Ok(etag) = HeaderValue::from_str(&format!("\"{}\"", resp.rule.spec_hash)) {
                out_headers.insert(ETAG, etag);
            }
            (status, out_headers, Json(resp)).into_response()
        }
        Err(err) => quota_error_response(&err),
    }
}

pub async fn list_rules(State(state): State<AppState>) -> Response {
    (StatusCode::OK, Json(state.quota.list_rules())).into_response()
}

pub async fn get_rule(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.quota.get_rule(&id) {
        Ok(rule) => {
            let mut out_headers = HeaderMap::new();
            if let Ok(etag) = HeaderValue::from_str(&format!("\"{}\"", rule.spec_hash)) {
                out_headers.insert(ETAG, etag);
            }
            (StatusCode::OK, out_headers, Json(rule)).into_response()
        }
        Err(err) => quota_error_response(&err),
    }
}

pub async fn evaluate_quota(
    State(state): State<AppState>,
    Json(payload): Json<EvaluateRequest>,
) -> Response {
    match state.quota.evaluate(payload).await {
        Ok(decision) => {
            let status = if decision.shadow || decision.allowed {
                StatusCode::OK
            } else if decision.source == DecisionSource::FailClosed {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };

            let mut out_headers = HeaderMap::new();
            insert_header(
                &mut out_headers,
                &HEADER_RATELIMIT_LIMIT,
                &decision.limit.to_string(),
            );
            insert_header(
                &mut out_headers,
                &HEADER_RATELIMIT_REMAINING,
                &decision.remaining.to_string(),
            );
            insert_header(
                &mut out_headers,
                &HEADER_RATELIMIT_RESET,
                &decision.reset_at_unix_secs.to_string(),
            );
            insert_header(
                &mut out_headers,
                &HEADER_RATELIMIT_POLICY,
                &format!("{};limit={}", decision.algorithm, decision.limit),
            );
            attach_governor_headers(
                &mut out_headers,
                GovernorHeaderMeta {
                    source: decision.source,
                    degraded: decision.degraded,
                    shadow: decision.shadow,
                    enforced: decision.enforced,
                    would_allow: decision.would_allow,
                    retry_after_secs: decision.retry_after_secs(),
                },
            );

            (status, out_headers, Json(decision)).into_response()
        }
        Err(err) => quota_error_response(&err),
    }
}

pub async fn acquire_lease(
    State(state): State<AppState>,
    Json(payload): Json<AcquireLeaseRequest>,
) -> Response {
    match state.quota.acquire_lease(payload).await {
        Ok(decision) => {
            let status = if decision.shadow || decision.acquired {
                StatusCode::OK
            } else if decision.source == DecisionSource::FailClosed {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };

            let mut out_headers = HeaderMap::new();
            insert_header(
                &mut out_headers,
                &HEADER_CONCURRENCY_LIMIT,
                &decision.max_concurrency.to_string(),
            );
            insert_header(
                &mut out_headers,
                &HEADER_CONCURRENCY_INFLIGHT,
                &decision.in_flight.to_string(),
            );
            insert_header(
                &mut out_headers,
                &HEADER_CONCURRENCY_REMAINING,
                &decision.remaining.to_string(),
            );
            if let Some(ref lease_id) = decision.lease_id {
                insert_header(&mut out_headers, &HEADER_LEASE_ID, lease_id);
            }
            if let Some(expires_at_ms) = decision.expires_at_ms {
                insert_header(
                    &mut out_headers,
                    &HEADER_LEASE_EXPIRES_AT,
                    &expires_at_ms.to_string(),
                );
            }
            attach_governor_headers(
                &mut out_headers,
                GovernorHeaderMeta {
                    source: decision.source,
                    degraded: decision.degraded,
                    shadow: decision.shadow,
                    enforced: decision.enforced,
                    would_allow: decision.would_acquire,
                    retry_after_secs: decision.retry_after_secs(),
                },
            );

            (status, out_headers, Json(decision)).into_response()
        }
        Err(err) => quota_error_response(&err),
    }
}

pub async fn release_lease(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.quota.release_lease(&id).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => quota_error_response(&err),
    }
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub limit: Option<usize>,
}

pub async fn list_audit_events(
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> Response {
    let limit = query.limit.unwrap_or(100).clamp(1, 1_000);
    (StatusCode::OK, Json(state.audit.snapshot(limit))).into_response()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResilienceStatusResponse {
    pub circuit_breaker: CircuitBreakerSnapshot,
    pub backpressure: BackpressureSnapshot,
    pub audit: AuditStats,
}

pub async fn resilience_status(State(state): State<AppState>) -> Response {
    let body = ResilienceStatusResponse {
        circuit_breaker: state.circuit_breaker.snapshot(),
        backpressure: state.backpressure.snapshot(),
        audit: state.audit.stats(),
    };
    (StatusCode::OK, Json(body)).into_response()
}

pub async fn prometheus_metrics(State(state): State<AppState>) -> Response {
    let audit = state.audit.stats();
    let cb = state.circuit_breaker.snapshot();
    let bp = state.backpressure.snapshot();
    let body = state.metrics.render_prometheus(&audit, &cb, &bp);
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
    );
    (StatusCode::OK, headers, body).into_response()
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy)]
struct GovernorHeaderMeta {
    source: DecisionSource,
    degraded: bool,
    shadow: bool,
    enforced: bool,
    would_allow: bool,
    retry_after_secs: u64,
}

fn attach_governor_headers(headers: &mut HeaderMap, meta: GovernorHeaderMeta) {
    insert_header(headers, &HEADER_GOVERNOR_SOURCE, &meta.source.to_string());
    insert_header(
        headers,
        &HEADER_GOVERNOR_DEGRADED,
        if meta.degraded { "true" } else { "false" },
    );
    insert_header(
        headers,
        &HEADER_GOVERNOR_SHADOW,
        if meta.shadow { "true" } else { "false" },
    );
    insert_header(
        headers,
        &HEADER_GOVERNOR_ENFORCED,
        if meta.enforced { "true" } else { "false" },
    );
    insert_header(
        headers,
        &HEADER_GOVERNOR_WOULD_ALLOW,
        if meta.would_allow { "true" } else { "false" },
    );

    if !meta.would_allow {
        if meta.shadow {
            insert_header(
                headers,
                &HEADER_GOVERNOR_WOULD_RETRY_AFTER,
                &meta.retry_after_secs.to_string(),
            );
        } else {
            insert_header(headers, &RETRY_AFTER, &meta.retry_after_secs.to_string());
        }
    }
}

fn insert_header(headers: &mut HeaderMap, name: &HeaderName, value: &str) {
    if let Ok(val) = HeaderValue::from_str(value) {
        headers.insert(name.clone(), val);
    }
}

fn quota_error_response(err: &QuotaError) -> Response {
    match err {
        QuotaError::Validation(val_err) => (
            StatusCode::BAD_REQUEST,
            Json(ApiErrorResponse {
                error: "validation_error".to_owned(),
                message: val_err.to_string(),
                details: None,
            }),
        )
            .into_response(),
        QuotaError::RuleNotFound(rule_id) => (
            StatusCode::NOT_FOUND,
            Json(ApiErrorResponse {
                error: "rule_not_found".to_owned(),
                message: err.to_string(),
                details: Some(json!({ "rule_id": rule_id })),
            }),
        )
            .into_response(),
        QuotaError::LeaseNotFound(lease_id) => (
            StatusCode::NOT_FOUND,
            Json(ApiErrorResponse {
                error: "lease_not_found".to_owned(),
                message: err.to_string(),
                details: Some(json!({ "lease_id": lease_id })),
            }),
        )
            .into_response(),
        QuotaError::BackendUnavailable(reason) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiErrorResponse {
                error: "backend_unavailable".to_owned(),
                message: err.to_string(),
                details: Some(json!({ "reason": reason })),
            }),
        )
            .into_response(),
        QuotaError::Conflict(RuleStoreError::SpecHashConflict {
            rule_id,
            existing_spec_hash,
            incoming_spec_hash,
            expected_spec_hash,
        }) => (
            StatusCode::CONFLICT,
            Json(ApiErrorResponse {
                error: "spec_hash_conflict".to_owned(),
                message: err.to_string(),
                details: Some(json!({
                    "rule_id": rule_id,
                    "existing_spec_hash": existing_spec_hash,
                    "incoming_spec_hash": incoming_spec_hash,
                    "expected_spec_hash": expected_spec_hash,
                })),
            }),
        )
            .into_response(),
        QuotaError::Conflict(RuleStoreError::MissingExpectedRule {
            rule_id,
            expected_spec_hash,
        }) => (
            StatusCode::CONFLICT,
            Json(ApiErrorResponse {
                error: "missing_expected_rule".to_owned(),
                message: err.to_string(),
                details: Some(json!({
                    "rule_id": rule_id,
                    "expected_spec_hash": expected_spec_hash,
                })),
            }),
        )
            .into_response(),
    }
}
