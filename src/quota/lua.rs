/// Atomic token-bucket quota script using exact scaled integer arithmetic.
///
/// - `KEYS[1]`: bucket hash key
/// - `ARGV[1]`: `capacity` (tokens)
/// - `ARGV[2]`: `refill_tokens`
/// - `ARGV[3]`: `refill_interval_ms`
/// - `ARGV[4]`: `cost`
/// - `ARGV[5]`: `override_now_ms` (`0` uses Redis server `TIME`)
///
/// Returns: `{ allowed (0|1), remaining, retry_after_ms, reset_after_ms, now_ms }`
pub const TOKEN_BUCKET_LUA: &str = r"
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_tokens = tonumber(ARGV[2])
local refill_interval_ms = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])
local now_ms = tonumber(ARGV[5])

if not now_ms or now_ms <= 0 then
  local t = redis.call('TIME')
  now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local max_scaled = capacity * refill_interval_ms
local cost_scaled = cost * refill_interval_ms
local full_refill_ms = math.ceil(max_scaled / refill_tokens)

local state = redis.call('HMGET', key, 'tokens_scaled', 'ts')
local tokens_scaled = tonumber(state[1])
local last_ts = tonumber(state[2])

if not tokens_scaled or not last_ts then
  tokens_scaled = max_scaled
  last_ts = now_ms
else
  local elapsed_ms = now_ms - last_ts
  if elapsed_ms >= full_refill_ms then
    tokens_scaled = max_scaled
    last_ts = now_ms
  elseif elapsed_ms > 0 then
    local added = elapsed_ms * refill_tokens
    tokens_scaled = math.min(max_scaled, tokens_scaled + added)
    last_ts = now_ms
  end
end

local allowed = 0
local retry_after_ms = 0

if cost > capacity then
  allowed = 0
  retry_after_ms = math.ceil((cost * refill_interval_ms) / refill_tokens)
elseif tokens_scaled >= cost_scaled then
  allowed = 1
  tokens_scaled = tokens_scaled - cost_scaled
else
  allowed = 0
  local deficit_scaled = cost_scaled - tokens_scaled
  retry_after_ms = math.ceil(deficit_scaled / refill_tokens)
end

local remaining = math.floor(tokens_scaled / refill_interval_ms)
local deficit_to_full = max_scaled - tokens_scaled
local reset_after_ms = 0
if deficit_to_full > 0 then
  reset_after_ms = math.ceil(deficit_to_full / refill_tokens)
end

local ttl_ms = math.max(2000, full_refill_ms * 2)
redis.call('HSET', key, 'tokens_scaled', string.format('%.0f', tokens_scaled), 'ts', string.format('%.0f', last_ts))
redis.call('PEXPIRE', key, ttl_ms)

return { allowed, remaining, retry_after_ms, reset_after_ms, now_ms }
";

/// Atomic exact weighted sliding-window quota script backed by a Redis ZSET log.
///
/// - `KEYS[1]`: sorted set key of active events (`score = timestamp_ms`, `member = "<seq>:<cost>"`)
/// - `KEYS[2]`: monotonic sequence counter key (sharing hash-tag with `KEYS[1]`)
/// - `ARGV[1]`: `limit` (max cost per rolling window)
/// - `ARGV[2]`: `window_ms`
/// - `ARGV[3]`: `cost`
/// - `ARGV[4]`: `override_now_ms` (`0` uses Redis server `TIME`)
///
/// Returns: `{ allowed (0|1), remaining, retry_after_ms, reset_after_ms, now_ms }`
pub const SLIDING_WINDOW_LUA: &str = r"
local zkey = KEYS[1]
local seq_key = KEYS[2]
local limit = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local now_ms = tonumber(ARGV[4])

if not now_ms or now_ms <= 0 then
  local t = redis.call('TIME')
  now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local cutoff = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', zkey, '-inf', cutoff)

local entries = redis.call('ZRANGE', zkey, 0, -1, 'WITHSCORES')
local used = 0
local n = #entries
local i = 1
while i <= n do
  local member = entries[i]
  local colon = string.find(member, ':', 1, true)
  local entry_cost = 1
  if colon then
    entry_cost = tonumber(string.sub(member, colon + 1)) or 1
  end
  used = used + entry_cost
  i = i + 2
end

local allowed = 0
local remaining = math.max(0, limit - used)
local retry_after_ms = 0

if cost > limit then
  allowed = 0
  retry_after_ms = window_ms
elseif used + cost <= limit then
  allowed = 1
  local seq = redis.call('INCR', seq_key)
  local member = tostring(seq) .. ':' .. tostring(cost)
  redis.call('ZADD', zkey, now_ms, member)
  used = used + cost
  remaining = math.max(0, limit - used)
else
  allowed = 0
  local needed = (used + cost) - limit
  local freed = 0
  local j = 1
  while j <= n do
    local member = entries[j]
    local score = tonumber(entries[j + 1])
    local colon = string.find(member, ':', 1, true)
    local entry_cost = 1
    if colon then
      entry_cost = tonumber(string.sub(member, colon + 1)) or 1
    end
    freed = freed + entry_cost
    if freed >= needed then
      retry_after_ms = math.max(1, (score + window_ms) - now_ms)
      break
    end
    j = j + 2
  end
  if retry_after_ms == 0 then
    retry_after_ms = window_ms
  end
end

local reset_after_ms = 0
local oldest = redis.call('ZRANGE', zkey, 0, 0, 'WITHSCORES')
if #oldest >= 2 then
  reset_after_ms = math.max(0, (tonumber(oldest[2]) + window_ms) - now_ms)
end

local ttl_ms = math.max(2000, window_ms * 2)
redis.call('PEXPIRE', zkey, ttl_ms)
redis.call('PEXPIRE', seq_key, ttl_ms)

return { allowed, remaining, retry_after_ms, reset_after_ms, now_ms }
";

#[derive(Debug, Clone)]
pub struct CompiledLuaScript {
    pub name: &'static str,
    pub source: &'static str,
    pub sha1: String,
}

impl CompiledLuaScript {
    pub fn new(name: &'static str, source: &'static str) -> Self {
        let sha1 = redis::Script::new(source).get_hash().to_owned();
        Self { name, source, sha1 }
    }
}
