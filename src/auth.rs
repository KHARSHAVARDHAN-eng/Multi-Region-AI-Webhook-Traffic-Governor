use std::hint::black_box;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

use crate::api::ApiErrorResponse;
use crate::audit::{AuditEventDraft, AuditEventKind};
use crate::config::AuthConfig;
use crate::server::AppState;

static HEADER_API_KEY: HeaderName = HeaderName::from_static("x-api-key");

/// Constant-time pre-hashed API-key authenticator.
#[derive(Clone, Default)]
pub struct ApiKeyAuth {
    key_digests: Arc<Vec<[u8; 32]>>,
}

impl ApiKeyAuth {
    pub fn from_config(config: &AuthConfig) -> Self {
        let digests = config
            .api_keys
            .iter()
            .map(|k| sha256_bytes(k.as_bytes()))
            .collect();
        Self {
            key_digests: Arc::new(digests),
        }
    }

    pub fn is_enabled(&self) -> bool {
        !self.key_digests.is_empty()
    }

    pub fn verify(&self, presented: &str) -> bool {
        if self.key_digests.is_empty() {
            return true;
        }
        let presented_digest = sha256_bytes(presented.as_bytes());
        let mut matched = false;
        for expected in self.key_digests.iter() {
            matched |= constant_time_digest_eq(&presented_digest, expected);
        }
        matched
    }
}

/// Constant-time comparison of two arbitrary byte slices via SHA-256 digest XOR accumulation.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = sha256_bytes(a);
    let db = sha256_bytes(b);
    constant_time_digest_eq(&da, &db)
}

fn constant_time_digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= black_box(x ^ y);
    }
    black_box(diff) == 0
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn extract_api_key(req: &Request) -> Option<&str> {
    if let Some(val) = req
        .headers()
        .get(&HEADER_API_KEY)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }

    if let Some(auth) = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth.trim();
        if let Some((scheme, token)) = trimmed.split_once(' ')
            && scheme.eq_ignore_ascii_case("bearer")
        {
            let token = token.trim();
            if !token.is_empty() {
                return Some(token);
            }
        }
    }

    None
}

pub async fn require_api_key(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if !state.auth.is_enabled() || req.uri().path() == "/healthz" {
        return next.run(req).await;
    }

    let path = req.uri().path().to_owned();
    let method = req.method().as_str().to_owned();

    if let Some(presented) = extract_api_key(&req)
        && state.auth.verify(presented)
    {
        return next.run(req).await;
    }

    state.metrics.record_auth_denied();
    state.audit.emit(AuditEventDraft {
        kind: AuditEventKind::AuthDenied,
        rule_id: None,
        subject: None,
        lease_id: None,
        source: None,
        detail: format!("unauthorized request to {method} {path}"),
    });

    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(ApiErrorResponse {
            error: "unauthorized".to_owned(),
            message: "missing or invalid API key".to_owned(),
            details: None,
        }),
    )
        .into_response();
    resp.headers_mut().insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"traffic-governor\""),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_compare_and_multi_key_auth() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"much-longer-secret"));

        let disabled = ApiKeyAuth::from_config(&AuthConfig::default());
        assert!(!disabled.is_enabled());
        assert!(disabled.verify("anything"));

        let enabled = ApiKeyAuth::from_config(&AuthConfig {
            api_keys: vec!["key-one".to_owned(), "key-two".to_owned()],
        });
        assert!(enabled.is_enabled());
        assert!(enabled.verify("key-one"));
        assert!(enabled.verify("key-two"));
        assert!(!enabled.verify("key-three"));
        assert!(!enabled.verify(""));
    }
}
