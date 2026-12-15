package service

import (
	"context"
	"time"

	"github.com/chinwe/risk-platform/internal/feature"
)

// WindowFeatureProvider serves sliding-window counters and 1m-bucketed HLL cardinality
// from an in-memory store in standalone mode while letting caller-supplied request features override.
type WindowFeatureProvider struct {
	store   *feature.MemoryWindowStore
	nowFunc func() time.Time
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

func (p *WindowFeatureProvider) Fetch(_ context.Context, req DecideRequest) (map[string]any, error) {
	out := make(map[string]any, len(req.Features)+2)
	if p != nil && p.store != nil {
		nowSec := p.nowFunc().Unix()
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
	for k, v := range req.Features {
		out[k] = v
	}
	return out, nil
}
