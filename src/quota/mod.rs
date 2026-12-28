pub mod dimensions;
pub mod engine;
pub mod fallback;
pub mod lua;
pub mod model;
pub mod redis_eval;
pub mod store;

pub use dimensions::{
    CostCombination, CostWeights, DimensionKey, KeyStrategy, MatchedWeight, RequestDimensions,
    normalize_rule_dimensions, resolve_subject_key,
};
pub use engine::{Clock, QuotaEngine, QuotaError, SystemClock};
pub use fallback::{BoundedMemoryLeaseManager, BoundedMemoryLimiter};
pub use lua::{
    CompiledLuaScript, LEASE_ACQUIRE_LUA, LEASE_RELEASE_LUA, SLIDING_WINDOW_LUA, TOKEN_BUCKET_LUA,
};
pub use model::{
    AcquireLeaseRequest, DecisionSource, EvaluateDecision, EvaluateRequest, FailureMode,
    LeaseDecision, ListRulesResponse, QuotaAlgorithm, ReleaseLeaseResponse, RuleRecord, RuleSpec,
    UpsertRuleRequest, UpsertRuleResponse, ValidationError,
};
pub use redis_eval::{
    BackendEvalOutcome, BackendLeaseOutcome, BackendReleaseOutcome, LeaseAcquireParams,
    LeaseBackend, QuotaBackend, QuotaBackendError, RedisLeaseBackend, RedisQuotaBackend,
    UnavailableLeaseBackend, UnavailableQuotaBackend,
};
pub use store::{RuleStore, RuleStoreError, UpsertOutcome};
