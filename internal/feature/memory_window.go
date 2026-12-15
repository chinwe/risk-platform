package feature

import (
	"context"
	"fmt"
	"sync"
)

// MemoryWindowStore is an in-memory 10s-bucketed sliding-window counter store
// whose bucket alignment and expiration semantics match RedisBucketedHashIncrLua.
type MemoryWindowStore struct {
	mu      sync.Mutex
	buckets map[string]map[int64]int64
}

func NewMemoryWindowStore() *MemoryWindowStore {
	return &MemoryWindowStore{
		buckets: make(map[string]map[int64]int64),
	}
}

func (s *MemoryWindowStore) Increment(ctx context.Context, key string, spec WindowSpec, nowSec int64, delta int64) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if spec.BucketSec <= 0 || spec.WindowSec <= 0 {
		return 0, fmt.Errorf("%w: invalid window spec", ErrInvalidEvent)
	}
	bucketSec := int64(spec.BucketSec)
	windowSec := int64(spec.WindowSec)
	curBucket := (nowSec / bucketSec) * bucketSec
	minBucket := curBucket - windowSec

	s.mu.Lock()
	defer s.mu.Unlock()

	keyBuckets := s.buckets[key]
	if keyBuckets == nil && delta > 0 {
		keyBuckets = make(map[int64]int64)
		s.buckets[key] = keyBuckets
	}
	if delta > 0 {
		keyBuckets[curBucket] += delta
	}

	var total int64
	for b, c := range keyBuckets {
		if b <= minBucket {
			delete(keyBuckets, b)
		} else {
			total += c
		}
	}
	if len(keyBuckets) == 0 {
		delete(s.buckets, key)
	}
	return total, nil
}

func (s *MemoryWindowStore) Count(key string, spec WindowSpec, nowSec int64) int64 {
	if spec.BucketSec <= 0 || spec.WindowSec <= 0 {
		return 0
	}
	bucketSec := int64(spec.BucketSec)
	windowSec := int64(spec.WindowSec)
	curBucket := (nowSec / bucketSec) * bucketSec
	minBucket := curBucket - windowSec

	s.mu.Lock()
	defer s.mu.Unlock()

	keyBuckets := s.buckets[key]
	if len(keyBuckets) == 0 {
		return 0
	}
	var total int64
	for b, c := range keyBuckets {
		if b <= minBucket {
			delete(keyBuckets, b)
		} else {
			total += c
		}
	}
	if len(keyBuckets) == 0 {
		delete(s.buckets, key)
	}
	return total
}
