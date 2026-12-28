/// Atomic token-bucket quota script using exact scaled integer arithmetic.
///
/// - `KEYS[1]`: bucket hash key
/// - `ARGV[1]`: `capacity` (tokens)
/// - `ARGV[2]`: `refill_tokens`
/// - `ARGV[3]`: `refill_interval_ms`
/// - `ARGV[4]`: `cost`
/// - `ARGV[5]`: `override_now_ms` (`0` uses Redis server `TIME`)
/// - `ARGV[6]`: `dry_run` (`0` mutates bucket, `1` evaluates read-only without mutating)
///
/// Returns: `{ allowed (0|1), remaining, retry_after_ms, reset_after_ms, now_ms }`
pub const TOKEN_BUCKET_LUA: &str = r"
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_tokens = tonumber(ARGV[2])
local refill_interval_ms = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])
local now_ms = tonumber(ARGV[5])
local dry_run = tonumber(ARGV[6]) or 0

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

if dry_run == 0 then
  local ttl_ms = math.max(2000, full_refill_ms * 2)
  redis.call('HSET', key, 'tokens_scaled', string.format('%.0f', tokens_scaled), 'ts', string.format('%.0f', last_ts))
  redis.call('PEXPIRE', key, ttl_ms)
end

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
/// - `ARGV[5]`: `dry_run` (`0` mutates window, `1` evaluates read-only without mutating)
///
/// Returns: `{ allowed (0|1), remaining, retry_after_ms, reset_after_ms, now_ms }`
pub const SLIDING_WINDOW_LUA: &str = r"
local zkey = KEYS[1]
local seq_key = KEYS[2]
local limit = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local now_ms = tonumber(ARGV[4])
local dry_run = tonumber(ARGV[5]) or 0

if not now_ms or now_ms <= 0 then
  local t = redis.call('TIME')
  now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local cutoff = now_ms - window_ms
if dry_run == 0 then
  redis.call('ZREMRANGEBYSCORE', zkey, '-inf', cutoff)
end

local entries = redis.call('ZRANGE', zkey, 0, -1, 'WITHSCORES')
local active_entries = {}
local used = 0
local n = #entries
local i = 1
while i <= n do
  local member = entries[i]
  local score = tonumber(entries[i + 1])
  if score and score > cutoff then
    local colon = string.find(member, ':', 1, true)
    local entry_cost = 1
    if colon then
      entry_cost = tonumber(string.sub(member, colon + 1)) or 1
    end
    used = used + entry_cost
    active_entries[#active_entries + 1] = { score, entry_cost }
  end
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
  if dry_run == 0 then
    local seq = redis.call('INCR', seq_key)
    local member = tostring(seq) .. ':' .. tostring(cost)
    redis.call('ZADD', zkey, now_ms, member)
  end
  used = used + cost
  remaining = math.max(0, limit - used)
else
  allowed = 0
  local needed = (used + cost) - limit
  local freed = 0
  for _, item in ipairs(active_entries) do
    local score = item[1]
    local entry_cost = item[2]
    freed = freed + entry_cost
    if freed >= needed then
      retry_after_ms = math.max(1, (score + window_ms) - now_ms)
      break
    end
  end
  if retry_after_ms == 0 then
    retry_after_ms = window_ms
  end
end

local reset_after_ms = 0
if #active_entries >= 1 then
  reset_after_ms = math.max(0, (active_entries[1][1] + window_ms) - now_ms)
elseif allowed == 1 then
  reset_after_ms = window_ms
end

if dry_run == 0 then
  local ttl_ms = math.max(2000, window_ms * 2)
  redis.call('PEXPIRE', zkey, ttl_ms)
  redis.call('PEXPIRE', seq_key, ttl_ms)
end

return { allowed, remaining, retry_after_ms, reset_after_ms, now_ms }
";

/// Atomic concurrency/admission lease acquisition with TTL expiry reclaim.
///
/// - `KEYS[1]`: active leases sorted set (`score = expires_at_ms`, `member = "<lease_id>:<cost>"`)
/// - `KEYS[2]`: lease metadata hash key (`{prefix}:lease:meta:{lease_id}`)
/// - `ARGV[1]`: `max_concurrency`
/// - `ARGV[2]`: `cost` (slots to acquire)
/// - `ARGV[3]`: `ttl_ms`
/// - `ARGV[4]`: `lease_id`
/// - `ARGV[5]`: `rule_id`
/// - `ARGV[6]`: `subject`
/// - `ARGV[7]`: `dry_run` (`0` mutates and stores lease, `1` read-only availability check)
/// - `ARGV[8]`: `override_now_ms` (`0` uses Redis server `TIME`)
///
/// Returns: `{ acquired (0|1), in_flight, remaining, expires_at_ms, retry_after_ms, reclaimed, now_ms }`
pub const LEASE_ACQUIRE_LUA: &str = r"
local zkey = KEYS[1]
local meta_key = KEYS[2]
local max_conc = tonumber(ARGV[1])
local cost = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])
local lease_id = ARGV[4]
local rule_id = ARGV[5]
local subject = ARGV[6]
local dry_run = tonumber(ARGV[7]) or 0
local now_ms = tonumber(ARGV[8])

if not now_ms or now_ms <= 0 then
  local t = redis.call('TIME')
  now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local reclaimed = 0
if dry_run == 0 then
  reclaimed = redis.call('ZREMRANGEBYSCORE', zkey, '-inf', now_ms)
end

local entries = redis.call('ZRANGE', zkey, 0, -1, 'WITHSCORES')
local active_entries = {}
local in_flight = 0
local n = #entries
local i = 1
while i <= n do
  local member = entries[i]
  local exp = tonumber(entries[i + 1])
  if exp and exp > now_ms then
    local colon = string.find(member, ':', 1, true)
    local c = 1
    if colon then
      c = tonumber(string.sub(member, colon + 1)) or 1
    end
    in_flight = in_flight + c
    active_entries[#active_entries + 1] = { exp, c }
  end
  i = i + 2
end

local acquired = 0
local expires_at_ms = 0
local retry_after_ms = 0
local remaining = math.max(0, max_conc - in_flight)

if cost > max_conc then
  acquired = 0
  retry_after_ms = ttl_ms
elseif in_flight + cost <= max_conc then
  acquired = 1
  expires_at_ms = now_ms + ttl_ms
  in_flight = in_flight + cost
  remaining = math.max(0, max_conc - in_flight)

  if dry_run == 0 then
    local member = lease_id .. ':' .. tostring(cost)
    redis.call('ZADD', zkey, expires_at_ms, member)
    redis.call('HSET', meta_key,
      'zkey', zkey,
      'member', member,
      'rule_id', rule_id,
      'subject', subject,
      'cost', tostring(cost),
      'expires_at_ms', tostring(expires_at_ms)
    )
    redis.call('PEXPIRE', meta_key, ttl_ms + 5000)

    local max_entry = redis.call('ZRANGE', zkey, -1, -1, 'WITHSCORES')
    local zttl = ttl_ms + 5000
    if #max_entry >= 2 then
      zttl = math.max(zttl, (tonumber(max_entry[2]) - now_ms) + 5000)
    end
    redis.call('PEXPIRE', zkey, zttl)
  end
else
  acquired = 0
  local needed = (in_flight + cost) - max_conc
  local freed = 0
  for _, item in ipairs(active_entries) do
    local exp = item[1]
    local c = item[2]
    freed = freed + c
    if freed >= needed then
      retry_after_ms = math.max(1, exp - now_ms)
      break
    end
  end
  if retry_after_ms == 0 then
    retry_after_ms = ttl_ms
  end
end

return { acquired, in_flight, remaining, expires_at_ms, retry_after_ms, reclaimed, now_ms }
";

/// Atomic concurrency lease release with expired-entry cleanup.
///
/// - `KEYS[1]`: active leases sorted set key (`zkey`)
/// - `KEYS[2]`: lease metadata hash key (`meta_key`)
/// - `ARGV[1]`: `member` (`"<lease_id>:<cost>"`)
/// - `ARGV[2]`: `override_now_ms` (`0` uses Redis server `TIME`)
///
/// Returns: `{ released (0|1), in_flight, now_ms }`
pub const LEASE_RELEASE_LUA: &str = r"
local zkey = KEYS[1]
local meta_key = KEYS[2]
local member = ARGV[1]
local now_ms = tonumber(ARGV[2])

if not now_ms or now_ms <= 0 then
  local t = redis.call('TIME')
  now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

redis.call('ZREMRANGEBYSCORE', zkey, '-inf', now_ms)
local removed = redis.call('ZREM', zkey, member)
redis.call('DEL', meta_key)

local entries = redis.call('ZRANGE', zkey, 0, -1, 'WITHSCORES')
local in_flight = 0
local n = #entries
local i = 1
while i <= n do
  local m = entries[i]
  local colon = string.find(m, ':', 1, true)
  local c = 1
  if colon then
    c = tonumber(string.sub(m, colon + 1)) or 1
  end
  in_flight = in_flight + c
  i = i + 2
end

return { removed, in_flight, now_ms }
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
