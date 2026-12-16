package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chinwe/risk-platform/internal/agentgov"
)

const RedisAgentHITLPutLua = `
local key = KEYS[1]
local payload = ARGV[1]
local ttlSec = tonumber(ARGV[2]) or 300
local approvalId = ARGV[3]
if ttlSec <= 0 then
  return 0
end
redis.call('SET', key, payload)
redis.call('EXPIRE', key, ttlSec)
if KEYS[2] and KEYS[2] ~= '' and approvalId and approvalId ~= '' then
  redis.call('SADD', KEYS[2], approvalId)
  local curTTL = redis.call('TTL', KEYS[2])
  if curTTL < ttlSec then
    redis.call('EXPIRE', KEYS[2], ttlSec)
  end
end
return 1
`

const RedisAgentHITLTransitionLua = `
local key = KEYS[1]
local toStatus = ARGV[1]
local approverId = ARGV[2]
local reason = ARGV[3]
local nowSec = tonumber(ARGV[4]) or 0

local existing = redis.call('GET', key)
if not existing then
  return 'NOT_FOUND'
end

local obj = cjson.decode(existing)
if obj.status ~= 'PENDING' then
  return 'INVALID_TRANSITION'
end

local expiresAt = tonumber(obj.expiresAt) or 0
if expiresAt <= nowSec then
  return 'EXPIRED'
end

obj.status = toStatus
obj.approverId = approverId
obj.decidedAt = nowSec
if reason and reason ~= '' then
  obj.reason = reason
end

local updated = cjson.encode(obj)
local ttlSec = expiresAt - nowSec
if ttlSec < 1 then
  ttlSec = 1
end

redis.call('SET', key, updated)
redis.call('EXPIRE', key, ttlSec)
return updated
`

type AgentApprovalStore struct {
	runner  ScriptRunner
	nowFunc func() time.Time
}

func NewAgentApprovalStore(runner ScriptRunner) *AgentApprovalStore {
	return &AgentApprovalStore{
		runner:  runner,
		nowFunc: time.Now,
	}
}

func AgentHITLKey(tenantID, approvalID string) string {
	return fmt.Sprintf("risk:agent:hitl:{%s}:%s", agentgov.NormalizeTenant(tenantID), strings.TrimSpace(approvalID))
}

func AgentHITLIndexKey(tenantID, subjectID, toolName, argsHash string) string {
	return fmt.Sprintf(
		"risk:agent:hitl:idx:{%s}:%s:%s:%s",
		agentgov.NormalizeTenant(tenantID),
		strings.TrimSpace(subjectID),
		strings.TrimSpace(toolName),
		strings.TrimSpace(argsHash),
	)
}

func (s *AgentApprovalStore) PutApproval(ctx context.Context, a agentgov.Approval) error {
	if s == nil || s.runner == nil {
		return errors.New("redis agent approval runner not configured")
	}
	if strings.TrimSpace(a.ApprovalID) == "" || strings.TrimSpace(a.SubjectID) == "" || strings.TrimSpace(a.ToolName) == "" {
		return agentgov.ErrInvalidRequest
	}
	a.TenantID = agentgov.NormalizeTenant(a.TenantID)
	a.ApprovalID = strings.TrimSpace(a.ApprovalID)
	a.SubjectID = strings.TrimSpace(a.SubjectID)
	a.ToolName = strings.TrimSpace(a.ToolName)
	a.ArgsHash = strings.TrimSpace(a.ArgsHash)

	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	ttlSec := a.ExpiresAt - s.nowFunc().Unix()
	if ttlSec <= 0 {
		ttlSec = 1
	}
	keys := []string{AgentHITLKey(a.TenantID, a.ApprovalID)}
	if a.Status == agentgov.StatusApproved {
		keys = append(keys, AgentHITLIndexKey(a.TenantID, a.SubjectID, a.ToolName, a.ArgsHash))
	}
	_, err = s.runner.EvalInt(ctx, RedisAgentHITLPutLua, keys, string(raw), ttlSec, a.ApprovalID)
	return err
}

func (s *AgentApprovalStore) GetApproval(ctx context.Context, tenantID, approvalID string) (agentgov.Approval, bool, error) {
	if s == nil || s.runner == nil {
		return agentgov.Approval{}, false, errors.New("redis agent approval runner not configured")
	}
	if strings.TrimSpace(approvalID) == "" {
		return agentgov.Approval{}, false, nil
	}
	key := AgentHITLKey(tenantID, approvalID)
	raw, ok, err := redisGet(ctx, s.runner, key)
	if err != nil || !ok {
		return agentgov.Approval{}, false, err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return agentgov.Approval{}, false, nil
	}
	var a agentgov.Approval
	if err := json.Unmarshal([]byte(trimmed), &a); err != nil {
		return agentgov.Approval{}, false, err
	}
	return a, true, nil
}

func (s *AgentApprovalStore) TransitionApproval(ctx context.Context, tenantID, approvalID string, to agentgov.ApprovalStatus, approverID, reason string, nowSec int64) (agentgov.Approval, error) {
	if s == nil || s.runner == nil {
		return agentgov.Approval{}, errors.New("redis agent approval runner not configured")
	}
	if strings.TrimSpace(approvalID) == "" || strings.TrimSpace(approverID) == "" {
		return agentgov.Approval{}, agentgov.ErrInvalidRequest
	}
	if to != agentgov.StatusApproved && to != agentgov.StatusDenied {
		return agentgov.Approval{}, agentgov.ErrInvalidTransition
	}
	if nowSec <= 0 {
		nowSec = s.nowFunc().Unix()
	}
	key := AgentHITLKey(tenantID, approvalID)
	raw, err := s.runner.EvalString(ctx, RedisAgentHITLTransitionLua, []string{key}, string(to), strings.TrimSpace(approverID), strings.TrimSpace(reason), nowSec)
	if err != nil {
		return agentgov.Approval{}, err
	}
	trimmed := strings.TrimSpace(raw)
	switch trimmed {
	case "", "NOT_FOUND":
		return agentgov.Approval{}, agentgov.ErrNotFound
	case "INVALID_TRANSITION":
		return agentgov.Approval{}, agentgov.ErrInvalidTransition
	case "EXPIRED":
		return agentgov.Approval{}, agentgov.ErrExpired
	}
	if trimmed[0] != '{' {
		return agentgov.Approval{}, agentgov.ErrNotFound
	}
	var a agentgov.Approval
	if err := json.Unmarshal([]byte(trimmed), &a); err != nil {
		return agentgov.Approval{}, err
	}
	if a.Status == agentgov.StatusApproved {
		ttlSec := a.ExpiresAt - nowSec
		if ttlSec < 1 {
			ttlSec = 1
		}
		idxKey := AgentHITLIndexKey(a.TenantID, a.SubjectID, a.ToolName, a.ArgsHash)
		if err := redisSAddExpire(ctx, s.runner, idxKey, a.ApprovalID, ttlSec); err != nil {
			return agentgov.Approval{}, err
		}
	}
	return a, nil
}

func (s *AgentApprovalStore) FindApproved(ctx context.Context, tenantID, subjectID, toolName, argsHash string, nowSec int64) (agentgov.Approval, bool, error) {
	if s == nil || s.runner == nil {
		return agentgov.Approval{}, false, errors.New("redis agent approval runner not configured")
	}
	if strings.TrimSpace(subjectID) == "" || strings.TrimSpace(toolName) == "" {
		return agentgov.Approval{}, false, nil
	}
	if nowSec <= 0 {
		nowSec = s.nowFunc().Unix()
	}
	idxKey := AgentHITLIndexKey(tenantID, subjectID, toolName, argsHash)
	ids, err := redisSMembers(ctx, s.runner, idxKey)
	if err != nil || len(ids) == 0 {
		return agentgov.Approval{}, false, err
	}

	var stale []string
	for _, id := range ids {
		raw, ok, err := redisGet(ctx, s.runner, AgentHITLKey(tenantID, id))
		if err != nil {
			return agentgov.Approval{}, false, err
		}
		if !ok {
			stale = append(stale, id)
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed[0] != '{' {
			stale = append(stale, id)
			continue
		}
		var a agentgov.Approval
		if err := json.Unmarshal([]byte(trimmed), &a); err != nil {
			return agentgov.Approval{}, false, err
		}
		if a.Status != agentgov.StatusApproved || a.ExpiresAt <= nowSec {
			stale = append(stale, id)
			continue
		}
		if len(stale) > 0 {
			_ = redisSRem(ctx, s.runner, idxKey, stale...)
		}
		return a, true, nil
	}
	if len(stale) > 0 {
		_ = redisSRem(ctx, s.runner, idxKey, stale...)
	}
	return agentgov.Approval{}, false, nil
}
