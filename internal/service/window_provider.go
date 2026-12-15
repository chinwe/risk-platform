package service

import (
	"context"
	"time"

	"github.com/chinwe/risk-platform/internal/feature"
)

// WindowFeatureProvider serves sliding-window counters from an in-memory store
// in standalone mode while letting caller-supplied request features override.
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
	out := make(map[string]any, len(req.Features)+1)
	if p != nil && p.store != nil {
		eventType := req.EventType
		if eventType == "" {
			eventType = req.Action
		}
		spec := feature.LookupWindowSpec(eventType)
		key := feature.WindowKey(req.TenantID, req.SubjectID, spec.FeatureKey)
		if count := p.store.Count(key, spec, p.nowFunc().Unix()); count > 0 {
			out[spec.FeatureKey] = count
		}
	}
	for k, v := range req.Features {
		out[k] = v
	}
	return out, nil
}
