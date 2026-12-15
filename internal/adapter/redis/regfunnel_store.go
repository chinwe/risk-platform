package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/chinwe/risk-platform/internal/regfunnel"
)

const RedisRegOTPUpsertLua = `
local key = KEYS[1]
local payload = ARGV[1]
local graceTTL = tonumber(ARGV[2]) or 60
local nowSec = tonumber(ARGV[3]) or 0
local ttlSec = tonumber(ARGV[4]) or 300
if ttlSec < 1 then
  ttlSec = 1
end

local obj = cjson.decode(payload)
local existing = redis.call('GET', key)
if existing and existing ~= '' then
  local prev = cjson.decode(existing)
  local prevExp = tonumber(prev.expiresAt) or 0
  if prevExp > nowSec and prev.currHash and prev.currHash ~= '' then
    local shiftedExp = nowSec + graceTTL
    if prevExp < shiftedExp then
      shiftedExp = prevExp
    end
    if shiftedExp > nowSec then
      obj.prevHash = prev.currHash
      obj.prevExpiresAt = shiftedExp
    else
      obj.prevHash = nil
      obj.prevExpiresAt = nil
    end
  else
    obj.prevHash = nil
    obj.prevExpiresAt = nil
  end
else
  obj.prevHash = nil
  obj.prevExpiresAt = nil
end

obj.attempts = 0
local updated = cjson.encode(obj)
redis.call('SET', key, updated)
redis.call('EXPIRE', key, ttlSec)
return updated
`

const RedisRegOTPVerifyConsumeLua = `
local key = KEYS[1]
local codeHash = ARGV[1]
local nowSec = tonumber(ARGV[2]) or 0

local existing = redis.call('GET', key)
if not existing or existing == '' then
  return 'NOT_FOUND'
end

local obj = cjson.decode(existing)
local exp = tonumber(obj.expiresAt) or 0
local prevExp = tonumber(obj.prevExpiresAt) or 0
local currValid = obj.currHash and obj.currHash ~= '' and exp > nowSec
local prevValid = obj.prevHash and obj.prevHash ~= '' and prevExp > nowSec

if not currValid and not prevValid then
  redis.call('DEL', key)
  return 'NOT_FOUND'
end

local attempts = tonumber(obj.attempts) or 0
if (currValid and obj.currHash == codeHash) or (prevValid and obj.prevHash == codeHash) then
  redis.call('DEL', key)
  return 'MATCHED:' .. tostring(attempts)
end

attempts = attempts + 1
local maxAttempts = tonumber(obj.maxAttempts) or 5
if maxAttempts < 1 then
  maxAttempts = 5
end
if attempts >= maxAttempts then
  redis.call('DEL', key)
  return 'BURNED:' .. tostring(attempts)
end

obj.attempts = attempts
local maxExp = exp
if prevExp > maxExp then
  maxExp = prevExp
end
local ttlSec = maxExp - nowSec
if ttlSec < 1 then
  ttlSec = 1
end
redis.call('SET', key, cjson.encode(obj))
redis.call('EXPIRE', key, ttlSec)
return 'INVALID:' .. tostring(attempts)
`

const RedisRegKVPutLua = `
local key = KEYS[1]
local payload = ARGV[1]
local ttlSec = tonumber(ARGV[2]) or 600
if ttlSec < 1 then
  ttlSec = 1
end
redis.call('SET', key, payload)
redis.call('EXPIRE', key, ttlSec)
return 1
`

const RedisRegKVGetLua = `
local key = KEYS[1]
local existing = redis.call('GET', key)
if not existing then
  return ''
end
return existing
`

const RedisRegKVConsumeLua = `
local key = KEYS[1]
local existing = redis.call('GET', key)
if not existing then
  return ''
end
redis.call('DEL', key)
return existing
`

var _ regfunnel.Store = (*RegFunnelStore)(nil)

type RegFunnelStore struct {
	runner  ScriptRunner
	nowFunc func() time.Time
}

func NewRegFunnelStore(runner ScriptRunner) *RegFunnelStore {
	return &RegFunnelStore{
		runner:  runner,
		nowFunc: time.Now,
	}
}

func RegOTPKey(tenantID, channel, targetHash string) string {
	return fmt.Sprintf("risk:reg:otp:%s:%s:%s", regfunnel.NormalizeTenant(tenantID), strings.ToLower(strings.TrimSpace(channel)), strings.TrimSpace(targetHash))
}

func RegStageKey(tenantID, token string) string {
	return fmt.Sprintf("risk:reg:stage:%s:%s", regfunnel.NormalizeTenant(tenantID), strings.TrimSpace(token))
}

func RegSessionKey(tenantID, token string) string {
	return fmt.Sprintf("risk:reg:sess:%s:%s", regfunnel.NormalizeTenant(tenantID), strings.TrimSpace(token))
}

func (s *RegFunnelStore) UpsertOTP(ctx context.Context, rec regfunnel.OTPRecord, graceTTLSec int64, nowSec int64) (regfunnel.OTPRecord, error) {
	if s == nil || s.runner == nil {
		return regfunnel.OTPRecord{}, errors.New("redis regfunnel runner not configured")
	}
	rec.TenantID = regfunnel.NormalizeTenant(rec.TenantID)
	rec.Channel = strings.ToLower(strings.TrimSpace(rec.Channel))
	rec.TargetHash = strings.TrimSpace(rec.TargetHash)
	rec.CurrHash = strings.TrimSpace(rec.CurrHash)
	if rec.Channel == "" || rec.TargetHash == "" || rec.CurrHash == "" {
		return regfunnel.OTPRecord{}, regfunnel.ErrInvalidRequest
	}
	if nowSec <= 0 {
		nowSec = s.nowFunc().Unix()
	}
	ttlSec := rec.ExpiresAt - nowSec
	if ttlSec < 1 {
		ttlSec = 1
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return regfunnel.OTPRecord{}, err
	}
	key := RegOTPKey(rec.TenantID, rec.Channel, rec.TargetHash)
	outRaw, err := s.runner.EvalString(ctx, RedisRegOTPUpsertLua, []string{key}, string(raw), graceTTLSec, nowSec, ttlSec)
	if err != nil {
		return regfunnel.OTPRecord{}, err
	}
	var updated regfunnel.OTPRecord
	if err := json.Unmarshal([]byte(strings.TrimSpace(outRaw)), &updated); err != nil {
		return regfunnel.OTPRecord{}, err
	}
	return updated, nil
}

func (s *RegFunnelStore) VerifyAndConsumeOTP(ctx context.Context, tenantID, channel, targetHash, codeHash string, nowSec int64) (bool, bool, int, error) {
	if s == nil || s.runner == nil {
		return false, false, 0, errors.New("redis regfunnel runner not configured")
	}
	ch := strings.ToLower(strings.TrimSpace(channel))
	th := strings.TrimSpace(targetHash)
	chash := strings.TrimSpace(codeHash)
	if ch == "" || th == "" || chash == "" {
		return false, false, 0, regfunnel.ErrInvalidRequest
	}
	if nowSec <= 0 {
		nowSec = s.nowFunc().Unix()
	}
	key := RegOTPKey(tenantID, ch, th)
	raw, err := s.runner.EvalString(ctx, RedisRegOTPVerifyConsumeLua, []string{key}, chash, nowSec)
	if err != nil {
		return false, false, 0, err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "NOT_FOUND" {
		return false, false, 0, regfunnel.ErrOTPNotFoundOrExpired
	}
	parts := strings.SplitN(trimmed, ":", 2)
	attempts := 0
	if len(parts) == 2 {
		attempts, _ = strconv.Atoi(parts[1])
	}
	switch parts[0] {
	case "MATCHED":
		return true, false, attempts, nil
	case "BURNED":
		return false, true, attempts, nil
	case "INVALID":
		return false, false, attempts, nil
	default:
		return false, false, 0, fmt.Errorf("redis regfunnel unexpected verify reply: %q", trimmed)
	}
}

func (s *RegFunnelStore) PutStageToken(ctx context.Context, st regfunnel.StageToken) error {
	if s == nil || s.runner == nil {
		return errors.New("redis regfunnel runner not configured")
	}
	st.TenantID = regfunnel.NormalizeTenant(st.TenantID)
	st.Token = strings.TrimSpace(st.Token)
	if st.Token == "" || st.EmailHash == "" {
		return regfunnel.ErrInvalidRequest
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	ttlSec := st.ExpiresAt - s.nowFunc().Unix()
	if ttlSec < 1 {
		ttlSec = 1
	}
	_, err = s.runner.EvalInt(ctx, RedisRegKVPutLua, []string{RegStageKey(st.TenantID, st.Token)}, string(raw), ttlSec)
	return err
}

func (s *RegFunnelStore) GetStageToken(ctx context.Context, tenantID, token string, nowSec int64) (regfunnel.StageToken, bool, error) {
	if s == nil || s.runner == nil {
		return regfunnel.StageToken{}, false, errors.New("redis regfunnel runner not configured")
	}
	tok := strings.TrimSpace(token)
	if tok == "" {
		return regfunnel.StageToken{}, false, nil
	}
	if nowSec <= 0 {
		nowSec = s.nowFunc().Unix()
	}
	raw, err := s.runner.EvalString(ctx, RedisRegKVGetLua, []string{RegStageKey(tenantID, tok)})
	if err != nil {
		return regfunnel.StageToken{}, false, err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return regfunnel.StageToken{}, false, nil
	}
	var st regfunnel.StageToken
	if err := json.Unmarshal([]byte(trimmed), &st); err != nil {
		return regfunnel.StageToken{}, false, err
	}
	if st.ExpiresAt <= nowSec {
		return regfunnel.StageToken{}, false, nil
	}
	return st, true, nil
}

func (s *RegFunnelStore) ConsumeStageToken(ctx context.Context, tenantID, token string, nowSec int64) (regfunnel.StageToken, bool, error) {
	if s == nil || s.runner == nil {
		return regfunnel.StageToken{}, false, errors.New("redis regfunnel runner not configured")
	}
	tok := strings.TrimSpace(token)
	if tok == "" {
		return regfunnel.StageToken{}, false, nil
	}
	if nowSec <= 0 {
		nowSec = s.nowFunc().Unix()
	}
	raw, err := s.runner.EvalString(ctx, RedisRegKVConsumeLua, []string{RegStageKey(tenantID, tok)})
	if err != nil {
		return regfunnel.StageToken{}, false, err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return regfunnel.StageToken{}, false, nil
	}
	var st regfunnel.StageToken
	if err := json.Unmarshal([]byte(trimmed), &st); err != nil {
		return regfunnel.StageToken{}, false, err
	}
	if st.ExpiresAt <= nowSec {
		return regfunnel.StageToken{}, false, nil
	}
	return st, true, nil
}

func (s *RegFunnelStore) PutSendSession(ctx context.Context, ss regfunnel.SendSession) error {
	if s == nil || s.runner == nil {
		return errors.New("redis regfunnel runner not configured")
	}
	ss.TenantID = regfunnel.NormalizeTenant(ss.TenantID)
	ss.Token = strings.TrimSpace(ss.Token)
	if ss.Token == "" || ss.EmailHash == "" {
		return regfunnel.ErrInvalidRequest
	}
	raw, err := json.Marshal(ss)
	if err != nil {
		return err
	}
	ttlSec := ss.ExpiresAt - s.nowFunc().Unix()
	if ttlSec < 1 {
		ttlSec = 1
	}
	_, err = s.runner.EvalInt(ctx, RedisRegKVPutLua, []string{RegSessionKey(ss.TenantID, ss.Token)}, string(raw), ttlSec)
	return err
}

func (s *RegFunnelStore) GetSendSession(ctx context.Context, tenantID, token string, nowSec int64) (regfunnel.SendSession, bool, error) {
	if s == nil || s.runner == nil {
		return regfunnel.SendSession{}, false, errors.New("redis regfunnel runner not configured")
	}
	tok := strings.TrimSpace(token)
	if tok == "" {
		return regfunnel.SendSession{}, false, nil
	}
	if nowSec <= 0 {
		nowSec = s.nowFunc().Unix()
	}
	raw, err := s.runner.EvalString(ctx, RedisRegKVGetLua, []string{RegSessionKey(tenantID, tok)})
	if err != nil {
		return regfunnel.SendSession{}, false, err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return regfunnel.SendSession{}, false, nil
	}
	var ss regfunnel.SendSession
	if err := json.Unmarshal([]byte(trimmed), &ss); err != nil {
		return regfunnel.SendSession{}, false, err
	}
	if ss.ExpiresAt <= nowSec {
		return regfunnel.SendSession{}, false, nil
	}
	return ss, true, nil
}
