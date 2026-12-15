package service

import (
	"context"
	"time"

	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/ssf"
)

// WindowFeatureProvider serves sliding-window counters, 1m-bucketed HLL cardinality,
// and SSF revocation signals from in-memory stores in standalone mode while letting
// caller-supplied request features override.
type WindowFeatureProvider struct {
	store      *feature.MemoryWindowStore
	ssfSignals ssf.SignalStore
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
	}
	for k, v := range req.Features {
		out[k] = v
	}
	return out, nil
}
