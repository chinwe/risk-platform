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
local idxKey = ARGV[3]
local approvalId = ARGV[4]
if ttlSec <= 0 then
  return 0
end
redis.call('SET', key, payload)
redis.call('EXPIRE', key, ttlSec)
if idxKey and idxKey ~= '' and approvalId and approvalId ~= '' then
  redis.call('SET', idxKey, approvalId)
  redis.call('EXPIRE', idxKey, ttlSec)
end
return 1
`

const RedisAgentHITLGetLua = `
local key = KEYS[1]
local existing = redis.call('GET', key)
if not existing then
  return ''
end
return existing
`

const RedisAgentHITLTransitionLua = `
local key = KEYS[1]
local toStatus = ARGV[1]
local approverId = ARGV[2]
local reason = ARGV[3]
local nowSec = tonumber(ARGV[4]) or 0
local idxPrefix = ARGV[5]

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

if toStatus == 'APPROVED' then
  local tenant = obj.tenantId or 'default'
  local subject = obj.subjectId or ''
  local tool = obj.toolName or ''
  local argsHash = obj.argsHash or ''
  local idxKey = idxPrefix .. tenant .. ':' .. subject .. ':' .. tool .. ':' .. argsHash
  redis.call('SET', idxKey, obj.approvalId or '')
  redis.call('EXPIRE', idxKey, ttlSec)
end

return updated
`

const RedisAgentHITLFindApprovedLua = `
local idxKey = KEYS[1]
local keyPrefix = ARGV[1]
local approvalId = redis.call('GET', idxKey)
if not approvalId or approvalId == '' then
  return ''
end
local rec = redis.call('GET', keyPrefix .. approvalId)
if not rec then
  return ''
end
return rec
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
	return fmt.Sprintf("risk:agent:hitl:%s:%s", agentgov.NormalizeTenant(tenantID), strings.TrimSpace(approvalID))
}

func AgentHITLIndexKey(tenantID, subjectID, toolName, argsHash string) string {
	return fmt.Sprintf(
		"risk:agent:hitl:idx:%s:%s:%s:%s",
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
	key := AgentHITLKey(a.TenantID, a.ApprovalID)
	idxKey := ""
	if a.Status == agentgov.StatusApproved {
		idxKey = AgentHITLIndexKey(a.TenantID, a.SubjectID, a.ToolName, a.ArgsHash)
	}
	_, err = s.runner.EvalInt(ctx, RedisAgentHITLPutLua, []string{key}, string(raw), ttlSec, idxKey, a.ApprovalID)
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
	raw, err := s.runner.EvalString(ctx, RedisAgentHITLGetLua, []string{key})
	if err != nil {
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
	raw, err := s.runner.EvalString(ctx, RedisAgentHITLTransitionLua, []string{key}, string(to), strings.TrimSpace(approverID), strings.TrimSpace(reason), nowSec, "risk:agent:hitl:idx:")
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
	keyPrefix := fmt.Sprintf("risk:agent:hitl:%s:", agentgov.NormalizeTenant(tenantID))
	raw, err := s.runner.EvalString(ctx, RedisAgentHITLFindApprovedLua, []string{idxKey}, keyPrefix)
	if err != nil {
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
	if a.Status != agentgov.StatusApproved || a.ExpiresAt <= nowSec {
		return agentgov.Approval{}, false, nil
	}
	return a, true, nil
}
