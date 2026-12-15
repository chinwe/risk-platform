package service

import (
	"context"
	"strings"
	"time"

	"github.com/chinwe/risk-platform/internal/agentgov"
	"github.com/chinwe/risk-platform/internal/dbsc"
	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/ssf"
)

// WindowFeatureProvider serves sliding-window counters, 1m-bucketed HLL cardinality,
// SSF revocation signals, and DBSC session binding state from in-memory stores in
// standalone mode while letting caller-supplied request features override.
type WindowFeatureProvider struct {
	store      *feature.MemoryWindowStore
	ssfSignals ssf.SignalStore
	dbscStore  dbsc.Store
	agentGov   *agentgov.Governor
	nowFunc    func() time.Time
}

func NewWindowFeatureProvider(store *feature.MemoryWindowStore, nowFunc func() time.Time) *WindowFeatureProvider {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &WindowFeatureProvider{
		store:   store,
		nowFunc: nowFunc,
	}
}

func (p *WindowFeatureProvider) SetSSFSignalStore(store ssf.SignalStore) {
	if p == nil {
		return
	}
	p.ssfSignals = store
}

func (p *WindowFeatureProvider) SetDBSCStore(store dbsc.Store) {
	if p == nil {
		return
	}
	p.dbscStore = store
}

func (p *WindowFeatureProvider) SetAgentGovernor(gov *agentgov.Governor) {
	if p == nil {
		return
	}
	p.agentGov = gov
}

func ResolveSessionID(req DecideRequest) string {
	if sid := strings.TrimSpace(req.SID); sid != "" {
		return sid
	}
	if req.Payload == nil {
		return ""
	}
	if raw, ok := req.Payload["sessionId"].(string); ok {
		if sid := strings.TrimSpace(raw); sid != "" {
			return sid
		}
	}
	if raw, ok := req.Payload["sid"].(string); ok {
		if sid := strings.TrimSpace(raw); sid != "" {
			return sid
		}
	}
	return ""
}

func (p *WindowFeatureProvider) Fetch(ctx context.Context, req DecideRequest) (map[string]any, error) {
	out := make(map[string]any, len(req.Features)+4)
	if p != nil {
		nowSec := p.nowFunc().Unix()
		if p.store != nil {
			eventType := req.EventType
			if eventType == "" {
				eventType = req.Action
			}
			spec := feature.LookupWindowSpec(eventType)
			key := feature.WindowKey(req.TenantID, req.SubjectID, spec.FeatureKey)
			if count := p.store.Count(key, spec, nowSec); count > 0 {
				out[spec.FeatureKey] = count
			}
			if hllSpec, ok := feature.LookupHLLSpec(eventType); ok {
				if group := feature.ResolveHLLGroup(hllSpec, req.Payload); group != "" {
					hllKeys := feature.HLLBucketKeys(req.TenantID, group, hllSpec.FeatureKey, hllSpec, nowSec)
					out[hllSpec.FeatureKey] = p.store.CountHLL(hllKeys)
				}
			}
		}
		if p.ssfSignals != nil && req.SubjectID != "" {
			if lvl, err := p.ssfSignals.GetSignal(ctx, req.TenantID, req.SubjectID, nowSec); err == nil {
				switch lvl {
				case ssf.SignalCAEPChallenge:
					out["ssf_session_revoked"] = true
				case ssf.SignalRISCCompromised:
					out["ssf_session_revoked"] = true
					out["ssf_account_compromised"] = true
				}
			}
		}
		if p.dbscStore != nil {
			if sid := ResolveSessionID(req); sid != "" {
				if sess, ok, err := p.dbscStore.GetSession(ctx, req.TenantID, sid, nowSec); err == nil && ok {
					if req.SubjectID == "" || sess.SubjectID == "" || sess.SubjectID == req.SubjectID {
						out["dbsc_bound"] = true
					}
				}
			}
		}
		eventType := req.EventType
		if eventType == "" {
			eventType = req.Action
		}
		if eventType == "agent.tool_call" && p.agentGov != nil {
			if depth, escalated, approved, err := p.agentGov.AssessToolCall(ctx, req.TenantID, req.SubjectID, req.Payload); err == nil {
				out["agent_delegation_depth"] = depth
				out["agent_scope_escalated"] = escalated
				out["agent_hitl_approved"] = approved
			}
		}
	}
	for k, v := range req.Features {
		out[k] = v
	}
	return out, nil
}
