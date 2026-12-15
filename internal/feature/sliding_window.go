package feature

import "sync"

// SlidingWindow is an in-memory ring-buffer sliding window for unit tests and local benchmarks.
// Production cloud-native deployments use the Redis Cluster Lua scripts below (10s bucketed Hash + 1m HLL).
type SlidingWindow struct {
	mu           sync.Mutex
	windowMillis int64
	capacity     int
	ring         []int64
	head         int
	size         int
}

func NewSlidingWindow(windowMillis int64, capacity int) *SlidingWindow {
	if windowMillis <= 0 {
		panic("windowMillis must be positive")
	}
	if capacity <= 0 {
		panic("capacity must be positive")
	}
	return &SlidingWindow{
		windowMillis: windowMillis,
		capacity:     capacity,
		ring:         make([]int64, capacity),
	}
}

func (w *SlidingWindow) Count(now int64) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.purge(now)
	return w.size
}

func (w *SlidingWindow) TryAcquire(now int64, limit int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.purge(now)
	if w.size >= limit {
		return false
	}
	w.ring[w.head] = now
	w.head = (w.head + 1) % w.capacity
	if w.size < w.capacity {
		w.size++
	}
	return true
}

func (w *SlidingWindow) purge(now int64) {
	for w.size > 0 {
		oldestIdx := (w.head - w.size) % w.capacity
		if oldestIdx < 0 {
			oldestIdx += w.capacity
		}
		if now-w.ring[oldestIdx] >= w.windowMillis {
			w.size--
		} else {
			break
		}
	}
}

// RedisBucketedHashIncrLua is the production Redis Cluster Lua script (rueidis) for
// 10s-bucketed sliding window counters, avoiding ZSET memory explosion under burst traffic.
// KEYS[1]: hash key (e.g. risk:win:{tenant}:{subject}:login_fail)
// ARGV[1]: current unix seconds, ARGV[2]: bucket size sec (10), ARGV[3]: window sec (300), ARGV[4]: increment (1)
const RedisBucketedHashIncrLua = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local bucket = tonumber(ARGV[2])
local win = tonumber(ARGV[3])
local incr = tonumber(ARGV[4])
local cur_bucket = math.floor(now / bucket) * bucket
local min_bucket = cur_bucket - win

if incr > 0 then
  redis.call('HINCRBY', key, tostring(cur_bucket), incr)
  redis.call('EXPIRE', key, win + bucket * 2)
end

local all = redis.call('HGETALL', key)
local total = 0
local expired = {}
for i = 1, #all, 2 do
  local b = tonumber(all[i])
  local c = tonumber(all[i+1])
  if b <= min_bucket then
    table.insert(expired, all[i])
  else
    total = total + c
  end
end
if #expired > 0 then
  redis.call('HDEL', key, unpack(expired))
end
return total
`

// RedisHLLWindowAddLua tracks distinct cardinality (e.g. login_fail_accounts_ip24) across 1m HLL buckets.
const RedisHLLWindowAddLua = `
local member = ARGV[1]
local ttl = tonumber(ARGV[2])
redis.call('PFADD', KEYS[1], member)
redis.call('EXPIRE', KEYS[1], ttl)
return redis.call('PFCOUNT', unpack(KEYS))
`

// RedisHLLWindowCountLua reads the union distinct cardinality across 1m HLL bucket keys without mutating state.
const RedisHLLWindowCountLua = `return redis.call('PFCOUNT', unpack(KEYS))`
