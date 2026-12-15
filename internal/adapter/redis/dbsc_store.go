package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chinwe/risk-platform/internal/dbsc"
)

const RedisDBSCBindLua = `
local key = KEYS[1]
local payload = ARGV[1]
local ttlSec = tonumber(ARGV[2]) or 86400
if ttlSec <= 0 then
  return 0
end
redis.call('SET', key, payload)
redis.call('EXPIRE', key, ttlSec)
return 1
`

const RedisDBSCChallengeConsumeLua = `
local key = KEYS[1]
local existing = redis.call('GET', key)
if not existing then
  return ''
end
redis.call('DEL', key)
return existing
`

const RedisDBSCGetLua = `
local key = KEYS[1]
local existing = redis.call('GET', key)
if not existing then
  return ''
end
return existing
`

const RedisDBSCRevokeLua = `
local key = KEYS[1]
return redis.call('DEL', key)
`

type DBSCStore struct {
	runner  ScriptRunner
	nowFunc func() time.Time
}

func NewDBSCStore(runner ScriptRunner) *DBSCStore {
	return &DBSCStore{
		runner:  runner,
		nowFunc: time.Now,
	}
}

func DBSCChallengeKey(tenantID, sessionID, nonce string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		t = "default"
	}
	return fmt.Sprintf("risk:dbsc:chal:%s:%s:%s", t, strings.TrimSpace(sessionID), strings.TrimSpace(nonce))
}

func DBSCSessionKey(tenantID, sessionID string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		t = "default"
	}
	return fmt.Sprintf("risk:dbsc:sess:%s:%s", t, strings.TrimSpace(sessionID))
}

func (s *DBSCStore) PutChallenge(ctx context.Context, ch dbsc.Challenge) error {
	if s == nil || s.runner == nil {
		return errors.New("redis dbsc runner not configured")
	}
	if strings.TrimSpace(ch.SessionID) == "" || strings.TrimSpace(ch.Nonce) == "" {
		return dbsc.ErrInvalidRequest
	}
	raw, err := json.Marshal(ch)
	if err != nil {
		return err
	}
	ttlSec := ch.ExpiresAt - s.nowFunc().Unix()
	if ttlSec <= 0 {
		ttlSec = 1
	}
	key := DBSCChallengeKey(ch.TenantID, ch.SessionID, ch.Nonce)
	_, err = s.runner.EvalInt(ctx, RedisDBSCBindLua, []string{key}, string(raw), ttlSec)
	return err
}

func (s *DBSCStore) ConsumeChallenge(ctx context.Context, tenantID, sessionID, nonce string, nowSec int64) (dbsc.Challenge, bool, error) {
	if s == nil || s.runner == nil {
		return dbsc.Challenge{}, false, errors.New("redis dbsc runner not configured")
	}
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(nonce) == "" {
		return dbsc.Challenge{}, false, nil
	}
	if nowSec <= 0 {
		nowSec = s.nowFunc().Unix()
	}
	key := DBSCChallengeKey(tenantID, sessionID, nonce)
	raw, err := s.runner.EvalString(ctx, RedisDBSCChallengeConsumeLua, []string{key})
	if err != nil {
		return dbsc.Challenge{}, false, err
	}
	if trimmed := strings.TrimSpace(raw); trimmed == "" || trimmed[0] != '{' {
		return dbsc.Challenge{}, false, nil
	}
	var ch dbsc.Challenge
	if err := json.Unmarshal([]byte(raw), &ch); err != nil {
		return dbsc.Challenge{}, false, err
	}
	if ch.ExpiresAt <= nowSec {
		return dbsc.Challenge{}, false, nil
	}
	return ch, true, nil
}

func (s *DBSCStore) BindSession(ctx context.Context, sess dbsc.BoundSession) error {
	if s == nil || s.runner == nil {
		return errors.New("redis dbsc runner not configured")
	}
	if strings.TrimSpace(sess.SessionID) == "" {
		return dbsc.ErrInvalidRequest
	}
	raw, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	ttlSec := sess.ExpiresAt - s.nowFunc().Unix()
	if ttlSec <= 0 {
		ttlSec = 1
	}
	key := DBSCSessionKey(sess.TenantID, sess.SessionID)
	_, err = s.runner.EvalInt(ctx, RedisDBSCBindLua, []string{key}, string(raw), ttlSec)
	return err
}

func (s *DBSCStore) GetSession(ctx context.Context, tenantID, sessionID string, nowSec int64) (dbsc.BoundSession, bool, error) {
	if s == nil || s.runner == nil {
		return dbsc.BoundSession{}, false, errors.New("redis dbsc runner not configured")
	}
	if strings.TrimSpace(sessionID) == "" {
		return dbsc.BoundSession{}, false, nil
	}
	if nowSec <= 0 {
		nowSec = s.nowFunc().Unix()
	}
	key := DBSCSessionKey(tenantID, sessionID)
	raw, err := s.runner.EvalString(ctx, RedisDBSCGetLua, []string{key})
	if err != nil {
		return dbsc.BoundSession{}, false, err
	}
	if trimmed := strings.TrimSpace(raw); trimmed == "" || trimmed[0] != '{' {
		return dbsc.BoundSession{}, false, nil
	}
	var sess dbsc.BoundSession
	if err := json.Unmarshal([]byte(raw), &sess); err != nil {
		return dbsc.BoundSession{}, false, err
	}
	if sess.ExpiresAt <= nowSec {
		return dbsc.BoundSession{}, false, nil
	}
	return sess, true, nil
}

func (s *DBSCStore) RevokeSession(ctx context.Context, tenantID, sessionID string) error {
	if s == nil || s.runner == nil {
		return errors.New("redis dbsc runner not configured")
	}
	if strings.TrimSpace(sessionID) == "" {
		return nil
	}
	key := DBSCSessionKey(tenantID, sessionID)
	_, err := s.runner.EvalInt(ctx, RedisDBSCRevokeLua, []string{key})
	return err
}
