pub mod api;
pub mod audit;
pub mod auth;
pub mod config;
pub mod health;
pub mod logging;
pub mod metrics;
pub mod quota;
pub mod redis;
pub mod resilience;
pub mod server;
pub mod shutdown;

pub use api::{ApiErrorResponse, ResilienceStatusResponse};
pub use audit::{
    AuditEmitter, AuditEvent, AuditEventDraft, AuditEventKind, AuditEventsResponse, AuditStats,
};
pub use auth::{ApiKeyAuth, constant_time_eq};
pub use config::{
    AppConfig, AuditConfig, AuthConfig, ConfigError, Environment, FailureMode, LogFormat,
    QuotaConfig, RedisConfig, ResilienceConfig, ServerConfig, ShedStatus,
};
pub use health::{CheckStatus, DependencyCheck, HealthChecks, HealthResponse, HealthStatus};
pub use logging::{
    HEADER_CORRELATION_ID, HEADER_REQUEST_ID, LogRedactor, RedactingMakeWriter, RequestContext,
    SharedBufferMakeWriter, init_tracing_with_redactor,
};
pub use metrics::{MetricsRegistry, PROMETHEUS_CONTENT_TYPE};
pub use quota::{
    AcquireLeaseRequest, BackendEvalOutcome, BackendLeaseOutcome, BackendReleaseOutcome,
    BoundedMemoryLeaseManager, BoundedMemoryLimiter, Clock, CostCombination, CostWeights,
    DecisionSource, DimensionKey, EvaluateDecision, EvaluateRequest, KeyStrategy,
    LeaseAcquireParams, LeaseBackend, LeaseDecision, ListRulesResponse, MatchedWeight,
    QuotaAlgorithm, QuotaBackend, QuotaBackendError, QuotaEngine, QuotaError, RedisLeaseBackend,
    RedisQuotaBackend, ReleaseLeaseResponse, RequestDimensions, RuleRecord, RuleSpec, RuleStore,
    RuleStoreError, SystemClock, UnavailableLeaseBackend, UnavailableQuotaBackend, UpsertOutcome,
    UpsertRuleRequest, UpsertRuleResponse, ValidationError,
};
pub use redis::{LiveRedisProbe, RedisCheckError, RedisHealthProbe};
pub use resilience::{
    BackpressureController, BackpressureSnapshot, CircuitBreakerSnapshot,
    CircuitBreakingLeaseBackend, CircuitBreakingQuotaBackend, CircuitState, RedisCircuitBreaker,
    ShedReason,
};
pub use server::{AppState, build_router, init_tracing, serve_with_shutdown};
pub use shutdown::shutdown_signal;
