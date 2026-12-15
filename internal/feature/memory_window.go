package feature

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// MemoryWindowStore is an in-memory sliding-window counter and 1m-bucketed distinct store
// whose bucket alignment and expiration semantics match RedisBucketedHashIncrLua and RedisHLLWindowAddLua.
type MemoryWindowStore struct {
	mu         sync.Mutex
	buckets    map[string]map[int64]int64
	hllBuckets map[string]map[string]struct{}
}

func NewMemoryWindowStore() *MemoryWindowStore {
	return &MemoryWindowStore{
		buckets:    make(map[string]map[int64]int64),
		hllBuckets: make(map[string]map[string]struct{}),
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

func (s *MemoryWindowStore) AddHLL(ctx context.Context, keys []string, member string, _ int, _ int64) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(keys) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if member != "" {
		bucket := s.hllBuckets[keys[0]]
		if bucket == nil {
			bucket = make(map[string]struct{})
			s.hllBuckets[keys[0]] = bucket
		}
		bucket[member] = struct{}{}
	}
	return s.countHLLLocked(keys), nil
}

func (s *MemoryWindowStore) CountHLL(keys []string) int64 {
	if len(keys) == 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.countHLLLocked(keys)
}

func (s *MemoryWindowStore) countHLLLocked(keys []string) int64 {
	active := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		active[k] = struct{}{}
	}
	if prefix, ok := hllKeyPrefix(keys[0]); ok {
		for k := range s.hllBuckets {
			if strings.HasPrefix(k, prefix) {
				if _, keep := active[k]; !keep {
					delete(s.hllBuckets, k)
				}
			}
		}
	}
	union := make(map[string]struct{})
	for _, k := range keys {
		for m := range s.hllBuckets[k] {
			union[m] = struct{}{}
		}
	}
	return int64(len(union))
}

func hllKeyPrefix(key string) (string, bool) {
	idx := strings.LastIndex(key, "}:")
	if idx < 0 {
		return "", false
	}
	return key[:idx+2], true
}
