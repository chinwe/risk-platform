package redis

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type IdempStore struct {
	runner ScriptRunner
}

func NewIdempStore(runner ScriptRunner) *IdempStore {
	return &IdempStore{runner: runner}
}

func IngestIdempKey(tenant, eventID string) string {
	return fmt.Sprintf("risk:ingest:idemp:{%s}:%s", tenant, eventID)
}

func SSFJTIKey(jti string) string {
	return fmt.Sprintf("risk:ssf:jti:%s", jti)
}

func (s *IdempStore) Claim(ctx context.Context, tenant, eventID string, ttl time.Duration) (bool, error) {
	if s == nil || s.runner == nil {
		return false, errors.New("redis idemp store runner not configured")
	}
	if strings.TrimSpace(tenant) == "" || strings.TrimSpace(eventID) == "" {
		return false, errors.New("tenant and eventID are required")
	}
	ttlSec := int64(ttl.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}
	return redisSetNXEX(ctx, s.runner, IngestIdempKey(tenant, eventID), "1", ttlSec)
}

func (s *IdempStore) ClaimJTI(ctx context.Context, jti string, ttl time.Duration) (bool, error) {
	if s == nil || s.runner == nil {
		return false, errors.New("redis idemp store runner not configured")
	}
	if strings.TrimSpace(jti) == "" {
		return false, errors.New("jti is required")
	}
	ttlSec := int64(ttl.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}
	return redisSetNXEX(ctx, s.runner, SSFJTIKey(jti), "1", ttlSec)
}

func redisSetNXEX(ctx context.Context, runner ScriptRunner, key, val string, ttlSec int64) (bool, error) {
	if ttlSec < 1 {
		ttlSec = 1
	}
	reply, err := redisDo(ctx, runner, "SET", key, val, "EX", strconv.FormatInt(ttlSec, 10), "NX")
	if err != nil {
		return false, err
	}
	if reply == nil {
		return false, nil
	}
	if s, ok := reply.(string); ok && strings.EqualFold(s, "OK") {
		return true, nil
	}
	return false, fmt.Errorf("redis SET NX unexpected reply %T", reply)
}
