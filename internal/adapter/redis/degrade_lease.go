package redis

import (
	"context"
	"errors"

	"github.com/chinwe/risk-platform/internal/degrade"
)

const DefaultDegradeLeaseKey = "risk:degrade:leases"

const RedisDegradeLeaseSyncLua = `
local key = KEYS[1]
local member = ARGV[1]
local level = tonumber(ARGV[2]) or 0
local expireMs = tonumber(ARGV[3]) or 0
local nowMs = tonumber(ARGV[4]) or 0
local hashTTL = tonumber(ARGV[5]) or 60
if level > 0 and expireMs > nowMs then
  redis.call('HSET', key, member, tostring(level) .. ':' .. tostring(expireMs))
  local curTTL = redis.call('TTL', key)
  if curTTL < hashTTL then
    redis.call('EXPIRE', key, hashTTL)
  end
else
  redis.call('HDEL', key, member)
end
local entries = redis.call('HGETALL', key)
local maxLvl = 0
for i = 1, #entries, 2 do
  local field = entries[i]
  local val = entries[i + 1]
  local sep = string.find(val, ':', 1, true)
  if sep then
    local lvl = tonumber(string.sub(val, 1, sep - 1)) or 0
    local exp = tonumber(string.sub(val, sep + 1)) or 0
    if exp <= nowMs then
      redis.call('HDEL', key, field)
    elseif lvl > maxLvl then
      maxLvl = lvl
    end
  else
    redis.call('HDEL', key, field)
  end
end
return maxLvl
`

type DegradeLeaseStore struct {
	runner ScriptRunner
	key    string
}

func NewDegradeLeaseStore(runner ScriptRunner) *DegradeLeaseStore {
	return &DegradeLeaseStore{
		runner: runner,
		key:    DefaultDegradeLeaseKey,
	}
}

func (s *DegradeLeaseStore) SyncLease(ctx context.Context, memberID string, state degrade.State, ttlMs int64, nowMs int64) (degrade.State, error) {
	if s == nil || s.runner == nil {
		return degrade.StateNormal, errors.New("redis degrade lease runner not configured")
	}
	level := state.Level()
	if level < 0 {
		level = 0
	}
	var expireMs int64
	hashTTLSec := int64(60)
	if level > 0 && ttlMs > 0 {
		expireMs = nowMs + ttlMs
		candidateTTL := (ttlMs+999)/1000 + 60
		if candidateTTL > hashTTLSec {
			hashTTLSec = candidateTTL
		}
	} else {
		level = 0
	}

	maxLvl, err := s.runner.EvalInt(ctx, RedisDegradeLeaseSyncLua, []string{s.key}, memberID, level, expireMs, nowMs, hashTTLSec)
	if err != nil {
		return degrade.StateNormal, err
	}
	return degrade.StateFromLevel(maxLvl), nil
}
