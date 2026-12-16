package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chinwe/risk-platform/internal/spaceguard"
)

const defaultSpaceGrantTTLSec = int64(2 * time.Hour / time.Second)

const RedisSpaceGrantPutLua = `
local grantKey = KEYS[1]
local idxKey = KEYS[2]
local payload = ARGV[1]
local grantID = ARGV[2]
local ttlSec = tonumber(ARGV[3]) or 7200
if ttlSec < 1 then
  ttlSec = 1
end

redis.call('SET', grantKey, payload)
redis.call('EXPIRE', grantKey, ttlSec)

redis.call('SADD', idxKey, grantID)
local curTTL = redis.call('TTL', idxKey)
if curTTL < ttlSec then
  redis.call('EXPIRE', idxKey, ttlSec)
end
return 1
`

const RedisSpaceGrantRevokeLua = `
local grantKey = KEYS[1]
local nowSec = tonumber(ARGV[1]) or 0
local raw = redis.call('GET', grantKey)
if not raw or raw == '' then
  return ''
end
local ok, g = pcall(cjson.decode, raw)
if not ok or type(g) ~= 'table' then
  return ''
end
if not g.revoked then
  g.revoked = true
  g.revokedAt = nowSec
  local updated = cjson.encode(g)
  local ttl = redis.call('TTL', grantKey)
  redis.call('SET', grantKey, updated)
  if ttl and ttl > 0 then
    redis.call('EXPIRE', grantKey, ttl)
  end
  return updated
end
return raw
`

var _ spaceguard.Store = (*SpaceGrantStore)(nil)

type SpaceGrantStore struct {
	runner ScriptRunner
}

func NewSpaceGrantStore(runner ScriptRunner) *SpaceGrantStore {
	return &SpaceGrantStore{runner: runner}
}

func SpaceGrantPrefix(customerTenantID string) string {
	return fmt.Sprintf("risk:space:grant:{%s}:", spaceguard.NormalizeTenant(customerTenantID))
}

func SpaceGrantKey(customerTenantID, grantID string) string {
	return SpaceGrantPrefix(customerTenantID) + strings.TrimSpace(grantID)
}

func SpaceGrantIndexKey(customerTenantID, spaceID, granteeSubjectID string) string {
	return fmt.Sprintf(
		"risk:space:grant:idx:{%s}:%s:%s",
		spaceguard.NormalizeTenant(customerTenantID),
		strings.TrimSpace(spaceID),
		strings.TrimSpace(granteeSubjectID),
	)
}

func (s *SpaceGrantStore) PutGrant(ctx context.Context, g spaceguard.InstallerGrant) error {
	if s == nil || s.runner == nil {
		return errors.New("redis spaceguard runner not configured")
	}
	g.CustomerTenantID = spaceguard.NormalizeTenant(g.CustomerTenantID)
	g.GrantID = strings.TrimSpace(g.GrantID)
	g.SpaceID = strings.TrimSpace(g.SpaceID)
	g.GranteeSubjectID = strings.TrimSpace(g.GranteeSubjectID)
	if g.GrantID == "" || g.SpaceID == "" || g.GranteeSubjectID == "" {
		return spaceguard.ErrInvalidRequest
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return err
	}
	ttlSec := g.ExpiresAt - g.CreatedAt
	if ttlSec <= 0 {
		ttlSec = defaultSpaceGrantTTLSec
	}
	keys := []string{
		SpaceGrantKey(g.CustomerTenantID, g.GrantID),
		SpaceGrantIndexKey(g.CustomerTenantID, g.SpaceID, g.GranteeSubjectID),
	}
	_, err = s.runner.EvalInt(ctx, RedisSpaceGrantPutLua, keys, string(raw), g.GrantID, ttlSec)
	return err
}

func (s *SpaceGrantStore) GetGrant(ctx context.Context, customerTenantID, grantID string) (spaceguard.InstallerGrant, bool, error) {
	if s == nil || s.runner == nil {
		return spaceguard.InstallerGrant{}, false, errors.New("redis spaceguard runner not configured")
	}
	gid := strings.TrimSpace(grantID)
	if gid == "" {
		return spaceguard.InstallerGrant{}, false, nil
	}
	raw, ok, err := redisGet(ctx, s.runner, SpaceGrantKey(customerTenantID, gid))
	if err != nil || !ok {
		return spaceguard.InstallerGrant{}, false, err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return spaceguard.InstallerGrant{}, false, nil
	}
	var g spaceguard.InstallerGrant
	if err := json.Unmarshal([]byte(trimmed), &g); err != nil {
		return spaceguard.InstallerGrant{}, false, err
	}
	return g, true, nil
}

func (s *SpaceGrantStore) RevokeGrant(ctx context.Context, customerTenantID, grantID string, nowSec int64) (spaceguard.InstallerGrant, error) {
	if s == nil || s.runner == nil {
		return spaceguard.InstallerGrant{}, errors.New("redis spaceguard runner not configured")
	}
	gid := strings.TrimSpace(grantID)
	if gid == "" {
		return spaceguard.InstallerGrant{}, spaceguard.ErrInvalidRequest
	}
	raw, err := s.runner.EvalString(ctx, RedisSpaceGrantRevokeLua, []string{SpaceGrantKey(customerTenantID, gid)}, nowSec)
	if err != nil {
		return spaceguard.InstallerGrant{}, err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return spaceguard.InstallerGrant{}, spaceguard.ErrNotFound
	}
	var g spaceguard.InstallerGrant
	if err := json.Unmarshal([]byte(trimmed), &g); err != nil {
		return spaceguard.InstallerGrant{}, err
	}
	return g, nil
}

func (s *SpaceGrantStore) FindActiveGrants(ctx context.Context, customerTenantID, spaceID, granteeSubjectID string, nowSec int64) ([]spaceguard.InstallerGrant, error) {
	if s == nil || s.runner == nil {
		return nil, errors.New("redis spaceguard runner not configured")
	}
	sp := strings.TrimSpace(spaceID)
	sub := strings.TrimSpace(granteeSubjectID)
	if sp == "" || sub == "" {
		return nil, nil
	}
	idxKey := SpaceGrantIndexKey(customerTenantID, sp, sub)
	ids, err := redisSMembers(ctx, s.runner, idxKey)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	var out []spaceguard.InstallerGrant
	var stale []string
	for _, gid := range ids {
		raw, ok, err := redisGet(ctx, s.runner, SpaceGrantKey(customerTenantID, gid))
		if err != nil {
			return nil, err
		}
		if !ok {
			stale = append(stale, gid)
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed[0] != '{' {
			stale = append(stale, gid)
			continue
		}
		var g spaceguard.InstallerGrant
		if err := json.Unmarshal([]byte(trimmed), &g); err != nil {
			return nil, err
		}
		if g.Revoked || g.ExpiresAt <= nowSec {
			stale = append(stale, gid)
			continue
		}
		out = append(out, g)
	}
	if len(stale) > 0 {
		_ = redisSRem(ctx, s.runner, idxKey, stale...)
	}
	return out, nil
}
