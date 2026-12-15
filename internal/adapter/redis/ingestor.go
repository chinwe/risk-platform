package redis

import (
	"context"
	"errors"

	"github.com/chinwe/risk-platform/internal/feature"
)

// WindowBackend executes sliding-window counter increments and HLL distinct writes via Redis Lua without
// coupling write-path failures to the read-path degrade.StateMachine.
type WindowBackend struct {
	runner ScriptRunner
}

func NewWindowBackend(runner ScriptRunner) *WindowBackend {
	return &WindowBackend{runner: runner}
}

func (b *WindowBackend) Increment(ctx context.Context, key string, spec feature.WindowSpec, nowSec int64, delta int64) (int64, error) {
	if b == nil || b.runner == nil {
		return 0, errors.New("redis script runner not configured")
	}
	return b.runner.EvalInt(ctx, feature.RedisBucketedHashIncrLua, []string{key}, nowSec, spec.BucketSec, spec.WindowSec, delta)
}

func (b *WindowBackend) AddHLL(ctx context.Context, keys []string, member string, ttlSec int, _ int64) (int64, error) {
	if b == nil || b.runner == nil {
		return 0, errors.New("redis script runner not configured")
	}
	if len(keys) == 0 {
		return 0, nil
	}
	return b.runner.EvalInt(ctx, feature.RedisHLLWindowAddLua, keys, member, ttlSec)
}
