pub mod api;
pub mod config;
pub mod health;
pub mod quota;
pub mod redis;
pub mod server;
pub mod shutdown;

pub use api::ApiErrorResponse;
pub use config::{
    AppConfig, ConfigError, Environment, FailureMode, LogFormat, QuotaConfig, RedisConfig,
    ServerConfig,
};
pub use health::{CheckStatus, DependencyCheck, HealthChecks, HealthResponse, HealthStatus};
pub use quota::{
    BackendEvalOutcome, BoundedMemoryLimiter, Clock, DecisionSource, EvaluateDecision,
    EvaluateRequest, ListRulesResponse, QuotaAlgorithm, QuotaBackend, QuotaBackendError,
    QuotaEngine, QuotaError, RedisQuotaBackend, RuleRecord, RuleSpec, RuleStore, RuleStoreError,
    SystemClock, UnavailableQuotaBackend, UpsertOutcome, UpsertRuleRequest, UpsertRuleResponse,
    ValidationError,
};
pub use redis::{LiveRedisProbe, RedisCheckError, RedisHealthProbe};
pub use server::{AppState, build_router, init_tracing, serve_with_shutdown};
pub use shutdown::shutdown_signal;
