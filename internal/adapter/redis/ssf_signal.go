package redis

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chinwe/risk-platform/internal/ssf"
)

const RedisSSFSignalSetLua = `
local key = KEYS[1]
local newRank = tonumber(ARGV[1]) or 0
local ttlSec = tonumber(ARGV[2]) or 1800
local nowSec = tonumber(ARGV[3]) or 0
if newRank <= 0 or ttlSec <= 0 then
  return 0
end
local finalRank = newRank
local finalExp = nowSec + ttlSec
local existing = redis.call('GET', key)
if existing then
  local sep = string.find(existing, ':', 1, true)
  if sep then
    local curRank = tonumber(string.sub(existing, 1, sep - 1)) or 0
    local curExp = tonumber(string.sub(existing, sep + 1)) or 0
    if curExp > nowSec then
      if curRank > finalRank then
        finalRank = curRank
      end
      if curExp > finalExp then
        finalExp = curExp
      end
    end
  end
end
local effTTL = finalExp - nowSec
if effTTL < ttlSec then
  effTTL = ttlSec
end
redis.call('SET', key, tostring(finalRank) .. ':' .. tostring(finalExp))
redis.call('EXPIRE', key, effTTL)
return finalRank
`

const RedisSSFSignalGetLua = `
local key = KEYS[1]
local nowSec = tonumber(ARGV[1]) or 0
local existing = redis.call('GET', key)
if not existing then
  return 0
end
local sep = string.find(existing, ':', 1, true)
if not sep then
  return 0
end
local curRank = tonumber(string.sub(existing, 1, sep - 1)) or 0
local curExp = tonumber(string.sub(existing, sep + 1)) or 0
if curExp <= nowSec then
  redis.call('DEL', key)
  return 0
end
return curRank
`

type SSFSignalStore struct {
	runner ScriptRunner
}

func NewSSFSignalStore(runner ScriptRunner) *SSFSignalStore {
	return &SSFSignalStore{runner: runner}
}

func SSFSignalKey(tenantID, subjectID string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		t = "default"
	}
	return fmt.Sprintf("risk:ssf:%s:%s", t, strings.TrimSpace(subjectID))
}

func (s *SSFSignalStore) SetSignal(ctx context.Context, tenantID, subjectID string, level ssf.SignalLevel, ttlSec int64, nowSec int64) error {
	if s == nil || s.runner == nil {
		return errors.New("redis ssf signal runner not configured")
	}
	subj := strings.TrimSpace(subjectID)
	if subj == "" || level == ssf.SignalNone || ttlSec <= 0 {
		return nil
	}
	if nowSec <= 0 {
		nowSec = time.Now().Unix()
	}
	key := SSFSignalKey(tenantID, subj)
	_, err := s.runner.EvalInt(ctx, RedisSSFSignalSetLua, []string{key}, level.Rank(), ttlSec, nowSec)
	return err
}

func (s *SSFSignalStore) GetSignal(ctx context.Context, tenantID, subjectID string, nowSec int64) (ssf.SignalLevel, error) {
	if s == nil || s.runner == nil {
		return ssf.SignalNone, errors.New("redis ssf signal runner not configured")
	}
	subj := strings.TrimSpace(subjectID)
	if subj == "" {
		return ssf.SignalNone, nil
	}
	if nowSec <= 0 {
		nowSec = time.Now().Unix()
	}
	key := SSFSignalKey(tenantID, subj)
	rank, err := s.runner.EvalInt(ctx, RedisSSFSignalGetLua, []string{key}, nowSec)
	if err != nil {
		return ssf.SignalNone, err
	}
	return ssf.SignalLevelFromRank(rank), nil
}
