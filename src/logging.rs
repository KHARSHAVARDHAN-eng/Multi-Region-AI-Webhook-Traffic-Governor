use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use tracing::Instrument;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::{LogFormat, TelemetryConfig};
use crate::quota::model::sha256_hex;
use crate::server::AppState;

pub static HEADER_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
pub static HEADER_CORRELATION_ID: HeaderName = HeaderName::from_static("x-correlation-id");

pub const REDACTED: &str = "[REDACTED]";
const MAX_CORRELATION_ID_LEN: usize = 128;

static REQ_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestContext {
    pub request_id: String,
    pub correlation_id: String,
}

/// Scrubs API keys, Bearer tokens, `X-API-Key` header values, and Redis credentials from log lines.
#[derive(Debug, Clone, Default)]
pub struct LogRedactor {
    exact_secrets: Arc<Vec<String>>,
}

impl LogRedactor {
    pub fn new(secrets: Vec<String>) -> Self {
        let mut filtered: Vec<String> = secrets
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        // Redact longest secrets first so substrings do not cause partial leaks.
        filtered.sort_by_key(|s| std::cmp::Reverse(s.len()));
        filtered.dedup();
        Self {
            exact_secrets: Arc::new(filtered),
        }
    }

    pub fn redact_text(&self, input: &str) -> String {
        let mut out = redact_redis_credentials(input);
        out = redact_bearer_tokens(&out);
        out = redact_key_value_secrets(&out);
        for secret in self.exact_secrets.iter() {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED);
            }
        }
        out
    }

    pub fn redact_headers(&self, headers: &HeaderMap) -> BTreeMap<String, String> {
        let mut sanitized = BTreeMap::new();
        for (name, value) in headers {
            let key = name.as_str().to_ascii_lowercase();
            let raw = value.to_str().unwrap_or("<non-utf8>");
            let cleaned = redact_header_value(&key, raw, self);
            sanitized.insert(key, cleaned);
        }
        sanitized
    }
}

pub fn redact_header_value(header_name: &str, value: &str, redactor: &LogRedactor) -> String {
    let lower = header_name.to_ascii_lowercase();
    match lower.as_str() {
        "x-api-key" | "api-key" | "x-auth-token" | "cookie" | "set-cookie" => REDACTED.to_owned(),
        "authorization" | "proxy-authorization" => {
            let trimmed = value.trim();
            if let Some((scheme, _)) = trimmed.split_once(' ') {
                format!("{scheme} {REDACTED}")
            } else {
                REDACTED.to_owned()
            }
        }
        _ => redactor.redact_text(value),
    }
}

/// Scrubs credentials in `redis://user:pass@host` or `rediss://:pass@host` URLs anywhere in text.
pub fn redact_redis_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some((prefix_pos, scheme_len)) = find_next_redis_scheme(rest) {
        let scheme_end = prefix_pos + scheme_len;
        out.push_str(&rest[..scheme_end]);
        let after_scheme = &rest[scheme_end..];

        let url_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | '}' | ']'))
            .unwrap_or(after_scheme.len());
        let candidate = &after_scheme[..url_end];

        if let Some(at_pos) = candidate.find('@') {
            let userinfo = &candidate[..at_pos];
            let host_part = &candidate[at_pos..];
            if let Some(colon_pos) = userinfo.find(':') {
                out.push_str(&userinfo[..=colon_pos]);
                out.push_str(REDACTED);
                out.push_str(host_part);
            } else {
                out.push_str(REDACTED);
                out.push_str(host_part);
            }
        } else {
            out.push_str(candidate);
        }

        rest = &after_scheme[url_end..];
    }

    out.push_str(rest);
    out
}

fn find_next_redis_scheme(s: &str) -> Option<(usize, usize)> {
    let lower = s.to_ascii_lowercase();
    let r1 = lower.find("redis://").map(|p| (p, 8));
    let r2 = lower.find("rediss://").map(|p| (p, 9));
    match (r1, r2) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Scrubs `Bearer <token>` (case-insensitive) anywhere in text.
pub fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    loop {
        let lower = rest.to_ascii_lowercase();
        let Some(pos) = lower.find("bearer ") else {
            out.push_str(rest);
            break;
        };

        out.push_str(&rest[..pos + 7]);
        let after = &rest[pos + 7..];
        let leading_ws = after.len() - after.trim_start_matches(' ').len();
        out.push_str(&after[..leading_ws]);
        let token_start = &after[leading_ws..];

        let token_len = token_start
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']' | ';'))
            .unwrap_or(token_start.len());

        if token_len > 0 {
            out.push_str(REDACTED);
        }
        rest = &token_start[token_len..];
    }

    out
}

/// Scrubs `x-api-key`, `api_key`, `api-key`, `password`, and `secret` values in key=val or JSON/header strings.
pub fn redact_key_value_secrets(input: &str) -> String {
    const KEYS: [&str; 6] = [
        "x-api-key",
        "x_api_key",
        "api-key",
        "api_key",
        "password",
        "secret",
    ];

    let mut current = input.to_owned();
    for key in KEYS {
        current = redact_single_key(&current, key);
    }
    current
}

fn redact_single_key(input: &str, needle: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    loop {
        let lower = rest.to_ascii_lowercase();
        let Some(pos) = lower.find(needle) else {
            out.push_str(rest);
            break;
        };

        // Ensure match is on a key boundary (not middle of a word like "mysecretword").
        let prev_ok = pos == 0 || !rest.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let end = pos + needle.len();
        out.push_str(&rest[..end]);
        rest = &rest[end..];

        if !prev_ok {
            continue;
        }

        // Consume optional closing quote around JSON key, whitespace, and ':' or '=' separator.
        let mut cursor = 0_usize;
        let bytes = rest.as_bytes();
        if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
            cursor += 1;
        }
        while cursor < bytes.len() && bytes[cursor] == b' ' {
            cursor += 1;
        }
        if cursor >= bytes.len() || (bytes[cursor] != b':' && bytes[cursor] != b'=') {
            continue;
        }
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor] == b' ' {
            cursor += 1;
        }

        // Preserve opening quote if present.
        let quote = if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
            let q = bytes[cursor];
            cursor += 1;
            Some(q)
        } else {
            None
        };

        out.push_str(&rest[..cursor]);
        let val_rest = &rest[cursor..];

        let val_end = if let Some(q) = quote {
            val_rest.find(char::from(q)).unwrap_or(val_rest.len())
        } else {
            val_rest
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']' | ';' | '&'))
                .unwrap_or(val_rest.len())
        };

        if val_end > 0 {
            out.push_str(REDACTED);
        }
        rest = &val_rest[val_end..];
    }

    out
}

/// `MakeWriter` decorator that redacts every emitted tracing log line before writing to the sink.
#[derive(Clone)]
pub struct RedactingMakeWriter<W> {
    inner: W,
    redactor: LogRedactor,
}

impl<W> RedactingMakeWriter<W> {
    pub fn new(inner: W, redactor: LogRedactor) -> Self {
        Self { inner, redactor }
    }
}

pub struct RedactingWriter<W: Write> {
    inner: W,
    redactor: LogRedactor,
    buf: Vec<u8>,
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return self.inner.flush();
        }
        let text = String::from_utf8_lossy(&self.buf);
        let redacted = self.redactor.redact_text(&text);
        self.buf.clear();
        self.inner.write_all(redacted.as_bytes())?;
        self.inner.flush()
    }
}

impl<W: Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl<'a, M> MakeWriter<'a> for RedactingMakeWriter<M>
where
    M: MakeWriter<'a>,
{
    type Writer = RedactingWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter {
            inner: self.inner.make_writer(),
            redactor: self.redactor.clone(),
            buf: Vec::with_capacity(256),
        }
    }
}

/// Shared in-memory buffer writer helper useful for verifying JSON log redaction in tests.
#[derive(Clone, Default)]
pub struct SharedBufferMakeWriter {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl SharedBufferMakeWriter {
    pub fn contents(&self) -> String {
        let guard = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&guard).into_owned()
    }
}

pub struct SharedBufferWriter(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBufferWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedBufferMakeWriter {
    type Writer = SharedBufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SharedBufferWriter(Arc::clone(&self.buf))
    }
}

pub fn init_tracing_with_redactor(telemetry: &TelemetryConfig, redactor: LogRedactor) {
    let filter = EnvFilter::try_new(&telemetry.log_level)
        .unwrap_or_else(|_| EnvFilter::new("info,traffic_governor=info"));
    let writer = RedactingMakeWriter::new(io::stdout, redactor);

    match telemetry.log_format {
        LogFormat::Json => {
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .json()
                        .with_current_span(true)
                        .with_span_list(true)
                        .with_writer(writer),
                )
                .try_init();
        }
        LogFormat::Pretty => {
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .compact()
                        .with_writer(writer),
                )
                .try_init();
        }
    }
}

pub async fn request_context_and_metrics(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();

    let request_id =
        extract_valid_id(req.headers(), &HEADER_REQUEST_ID).unwrap_or_else(|| generate_id("req"));
    let correlation_id = extract_valid_id(req.headers(), &HEADER_CORRELATION_ID)
        .unwrap_or_else(|| request_id.clone());

    let ctx = RequestContext {
        request_id: request_id.clone(),
        correlation_id: correlation_id.clone(),
    };
    req.extensions_mut().insert(ctx);

    let sanitized_headers = state.redactor.redact_headers(req.headers());
    let span = tracing::info_span!(
        "http_request",
        request_id = %request_id,
        correlation_id = %correlation_id,
        method = %method,
        path = %path
    );

    async move {
        let mut resp = next.run(req).await;
        let elapsed = started.elapsed();
        let status = resp.status().as_u16();
        let latency_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);

        state.metrics.record_http_request(status, elapsed);

        tracing::info!(
            status,
            latency_ms,
            request_id = %request_id,
            correlation_id = %correlation_id,
            x_api_key = sanitized_headers.get("x-api-key").map_or("none", String::as_str),
            authorization = sanitized_headers.get("authorization").map_or("none", String::as_str),
            "Completed HTTP request"
        );

        let out_headers = resp.headers_mut();
        if let Ok(val) = HeaderValue::from_str(&correlation_id) {
            out_headers.insert(HEADER_CORRELATION_ID.clone(), val);
        }
        if let Ok(val) = HeaderValue::from_str(&request_id) {
            out_headers.insert(HEADER_REQUEST_ID.clone(), val);
        }

        resp
    }
    .instrument(span)
    .await
}

fn extract_valid_id(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let raw = headers.get(name)?.to_str().ok()?.trim();
    if raw.is_empty() || raw.len() > MAX_CORRELATION_ID_LEN {
        return None;
    }
    if raw.chars().any(char::is_control) {
        return None;
    }
    Some(raw.to_owned())
}

fn generate_id(prefix: &str) -> String {
    let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let digest = sha256_hex(format!("{prefix}:{nanos}:{seq}").as_bytes());
    format!("{prefix}_{}", &digest[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bearer_api_key_headers_and_redis_credentials() {
        let redactor = LogRedactor::new(vec!["super-secret-api-key-999".to_owned()]);

        let sample = concat!(
            "connect redis://admin:my_redis_pass@redis.internal:6381/0 ",
            "and rediss://:tls_secret@eu.redis:6380/1 ",
            "header Authorization: Bearer eyJhbGciOi.secret.sig ",
            "X-API-Key: super-secret-api-key-999 ",
            "api_key=\"inline-key-42\" password=hunter2"
        );

        let cleaned = redactor.redact_text(sample);
        assert!(
            !cleaned.contains("my_redis_pass"),
            "leaked redis pass: {cleaned}"
        );
        assert!(
            !cleaned.contains("tls_secret"),
            "leaked rediss pass: {cleaned}"
        );
        assert!(
            !cleaned.contains("eyJhbGciOi.secret.sig"),
            "leaked bearer: {cleaned}"
        );
        assert!(
            !cleaned.contains("super-secret-api-key-999"),
            "leaked api key: {cleaned}"
        );
        assert!(
            !cleaned.contains("inline-key-42"),
            "leaked inline api_key: {cleaned}"
        );
        assert!(!cleaned.contains("hunter2"), "leaked password: {cleaned}");
        assert!(cleaned.contains("redis://admin:[REDACTED]@redis.internal:6381/0"));
        assert!(cleaned.contains("rediss://:[REDACTED]@eu.redis:6380/1"));
        assert!(cleaned.contains("Bearer [REDACTED]"));
    }

    #[test]
    fn redacting_json_subscriber_never_emits_secrets_and_preserves_valid_json() {
        let redactor = LogRedactor::new(vec!["top-secret-key-xyz".to_owned()]);
        let buf = SharedBufferMakeWriter::default();
        let writer = RedactingMakeWriter::new(buf.clone(), redactor);

        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(true)
                .with_writer(writer),
        );

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "http_request",
                request_id = "req_abc123",
                correlation_id = "corr_xyz789"
            );
            let _enter = span.enter();
            tracing::info!(
                auth = "Bearer secret-jwt-token",
                redis_url = "redis://user:rpass123@127.0.0.1:6381/0",
                raw_key = "top-secret-key-xyz",
                "testing redaction"
            );
        });

        let emitted = buf.contents();
        assert!(!emitted.contains("secret-jwt-token"));
        assert!(!emitted.contains("rpass123"));
        assert!(!emitted.contains("top-secret-key-xyz"));
        assert!(emitted.contains("req_abc123"));
        assert!(emitted.contains("corr_xyz789"));

        let parsed: serde_json::Value =
            serde_json::from_str(emitted.trim()).expect("redacted line must remain valid JSON");
        assert_eq!(parsed["span"]["request_id"], "req_abc123");
        assert_eq!(parsed["span"]["correlation_id"], "corr_xyz789");
    }
}
