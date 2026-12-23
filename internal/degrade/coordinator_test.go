package degrade

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type memLeaseEntry struct {
	level    int
	expireMs int64
}

type memLeaseSyncer struct {
	mu      sync.Mutex
	entries map[string]memLeaseEntry
	failErr error
}

func newMemLeaseSyncer() *memLeaseSyncer {
	return &memLeaseSyncer{entries: make(map[string]memLeaseEntry)}
}

func (s *memLeaseSyncer) SetError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failErr = err
}

func (s *memLeaseSyncer) SyncLease(_ context.Context, memberID string, state State, ttlMs int64, nowMs int64) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return StateNormal, s.failErr
	}
	lvl := state.Level()
	if lvl > 0 && ttlMs > 0 {
		s.entries[memberID] = memLeaseEntry{level: lvl, expireMs: nowMs + ttlMs}
	} else {
		delete(s.entries, memberID)
	}
	maxLvl := int64(0)
	for k, e := range s.entries {
		if e.expireMs <= nowMs {
			delete(s.entries, k)
			continue
		}
		if int64(e.level) > maxLvl {
			maxLvl = int64(e.level)
		}
	}
	return StateFromLevel(maxLvl), nil
}

func TestStateHelpers(t *testing.T) {
	if !StateNormal.Valid() || !StateD1.Valid() || !StateD2.Valid() {
		t.Fatal("expected standard states to be valid")
	}
	if State("D3").Valid() || State("").Valid() {
		t.Fatal("expected unknown states to be invalid")
	}
	if StateNormal.Level() != 0 || StateD1.Level() != 1 || StateD2.Level() != 2 || State("X").Level() != -1 {
		t.Fatal("unexpected state levels")
	}
	if StateFromLevel(0) != StateNormal || StateFromLevel(1) != StateD1 || StateFromLevel(2) != StateD2 || StateFromLevel(99) != StateNormal {
		t.Fatal("unexpected StateFromLevel mapping")
	}
	if StrongestState(StateNormal, StateD1) != StateD1 {
		t.Fatal("expected D1 > NORMAL")
	}
	if StrongestState(StateD2, StateD1) != StateD2 {
		t.Fatal("expected D2 > D1")
	}
	if StrongestState(State("bad"), StateNormal) != StateNormal {
		t.Fatal("expected NORMAL > invalid")
	}
}

func TestCoordinatorManualOverrideAndTTL(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	coord := NewCoordinator(CoordinatorConfig{
		ReplicaID: "pod-a",
		NowFunc:   func() time.Time { return now },
	})

	if _, err := coord.SetManual(context.Background(), State("INVALID"), 0, "ops", "bad"); err == nil {
		t.Fatal("expected invalid state error")
	}
	if _, err := coord.SetManual(context.Background(), StateD1, -time.Second, "ops", "neg"); err == nil {
		t.Fatal("expected negative ttl error")
	}
	if _, err := coord.SetManual(context.Background(), StateD1, 86401*time.Second, "ops", "too long"); err == nil {
		t.Fatal("expected max ttl error")
	}

	st, err := coord.SetManual(context.Background(), StateD2, 60*time.Second, "ops", "drill")
	if err != nil {
		t.Fatalf("SetManual D2 failed: %v", err)
	}
	if st.EffectiveState != StateD2 || st.ManualState != StateD2 || st.ManualExpiresAt == "" {
		t.Fatalf("unexpected status after D2 manual set: %+v", st)
	}

	now = now.Add(61 * time.Second)
	if got := coord.State(); got != StateNormal {
		t.Fatalf("expected manual override to expire to NORMAL, got %s", got)
	}

	if _, err := coord.SetManual(context.Background(), StateD1, 0, "ops", "default ttl"); err != nil {
		t.Fatalf("SetManual D1 failed: %v", err)
	}
	if coord.State() != StateD1 {
		t.Fatalf("expected D1, got %s", coord.State())
	}
	cleared, err := coord.SetManual(context.Background(), StateNormal, 0, "ops", "recover")
	if err != nil {
		t.Fatalf("SetManual NORMAL failed: %v", err)
	}
	if cleared.EffectiveState != StateNormal || cleared.ManualState != "" || cleared.ManualExpiresAt != "" {
		t.Fatalf("expected cleared manual status, got %+v", cleared)
	}
}

func TestCoordinatorClusterPropagationAndFallback(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	syncer := newMemLeaseSyncer()

	smA := NewStateMachine(StandardPolicy())
	smB := NewStateMachine(StandardPolicy())

	coordA := NewCoordinator(CoordinatorConfig{
		Machine:   smA,
		Syncer:    syncer,
		ReplicaID: "pod-a",
		LeaseTTL:  5 * time.Second,
		NowFunc:   nowFn,
	})
	coordB := NewCoordinator(CoordinatorConfig{
		Machine:   smB,
		Syncer:    syncer,
		ReplicaID: "pod-b",
		LeaseTTL:  5 * time.Second,
		NowFunc:   nowFn,
	})

	ctx := context.Background()
	stA, err := coordA.SetManual(ctx, StateD2, 30*time.Second, "ops", "cluster drill")
	if err != nil {
		t.Fatalf("SetManual D2: %v", err)
	}
	if stA.EffectiveState != StateD2 || !stA.ClusterSynced {
		t.Fatalf("expected pod-a D2 synced, got %+v", stA)
	}

	if got := coordB.SyncOnce(ctx); got != StateD2 {
		t.Fatalf("expected pod-b to observe D2 from cluster lease, got %s", got)
	}
	stB := coordB.Status()
	if stB.LocalState != StateNormal || stB.ClusterState != StateD2 || !stB.ClusterSynced {
		t.Fatalf("unexpected pod-b status: %+v", stB)
	}

	// Simulate Redis outage: pod-b falls back to local state after leaseTTL expires.
	syncer.SetError(errors.New("redis unreachable"))
	if got := coordB.SyncOnce(ctx); got != StateD2 {
		t.Fatalf("expected pod-b to keep cached cluster D2 before lease expiry, got %s", got)
	}
	now = now.Add(6 * time.Second)
	if got := coordB.State(); got != StateNormal {
		t.Fatalf("expected pod-b to fall back to local NORMAL after cluster lease expiry, got %s", got)
	}
	if coordB.Status().ClusterSynced {
		t.Fatal("expected clusterSynced=false after sync error and lease expiry")
	}

	// Recover Redis and clear manual override from pod-a.
	syncer.SetError(nil)
	if _, err := coordA.SetManual(ctx, StateNormal, 0, "ops", "clear"); err != nil {
		t.Fatalf("SetManual NORMAL: %v", err)
	}
	if got := coordB.SyncOnce(ctx); got != StateNormal {
		t.Fatalf("expected pod-b to recover to NORMAL, got %s", got)
	}

	// Local StateMachine escalation on pod-a propagates to pod-b.
	smA.OnSignal(false, 1.0, 200, now.UnixMilli())
	if got := coordA.SyncOnce(ctx); got != StateD2 {
		t.Fatalf("expected pod-a local D2, got %s", got)
	}
	if got := coordB.SyncOnce(ctx); got != StateD2 {
		t.Fatalf("expected pod-b to receive pod-a local D2, got %s", got)
	}

	metrics := coordB.PrometheusMetrics()
	for _, want := range []string{
		`risk_degrade_state{state="NORMAL"} 0`,
		`risk_degrade_state{state="D1"} 0`,
		`risk_degrade_state{state="D2"} 1`,
		`risk_degrade_sync_total{outcome="ok"}`,
		`risk_degrade_sync_total{outcome="error"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("expected metrics to contain %q, got:\n%s", want, metrics)
		}
	}
}

func TestCoordinatorCrossPodManualClearAndDowngrade(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	syncer := newMemLeaseSyncer()

	coordA := NewCoordinator(CoordinatorConfig{
		ReplicaID: "pod-a",
		Syncer:    syncer,
		LeaseTTL:  10 * time.Second,
		NowFunc:   nowFn,
	})
	coordB := NewCoordinator(CoordinatorConfig{
		ReplicaID: "pod-b",
		Syncer:    syncer,
		LeaseTTL:  10 * time.Second,
		NowFunc:   nowFn,
	})
	ctx := context.Background()

	// Pod A sets manual D2 -> Pod B observes D2.
	if _, err := coordA.SetManual(ctx, StateD2, 300*time.Second, "ops", "drill"); err != nil {
		t.Fatalf("SetManual D2 on pod-a: %v", err)
	}
	if got := coordB.SyncOnce(ctx); got != StateD2 {
		t.Fatalf("expected pod-b to observe D2, got %s", got)
	}

	// Pod B downgrades manual override to D1 -> Pod A reconciles down to D1 without resurrecting D2.
	if _, err := coordB.SetManual(ctx, StateD1, 300*time.Second, "ops", "step down"); err != nil {
		t.Fatalf("SetManual D1 on pod-b: %v", err)
	}
	now = now.Add(2 * time.Second)
	if got := coordA.SyncOnce(ctx); got != StateD1 {
		t.Fatalf("expected pod-a to reconcile to D1 after pod-b downgrade, got %s", got)
	}
	if got := coordB.SyncOnce(ctx); got != StateD1 {
		t.Fatalf("expected pod-b to stay D1, got %s", got)
	}

	// Pod A clears manual override to NORMAL -> Pod B reconciles to NORMAL and admin:manual stays absent.
	if _, err := coordA.SetManual(ctx, StateNormal, 0, "ops", "end drill"); err != nil {
		t.Fatalf("SetManual NORMAL on pod-a: %v", err)
	}
	now = now.Add(2 * time.Second)
	if got := coordB.SyncOnce(ctx); got != StateNormal {
		t.Fatalf("expected pod-b to reconcile to NORMAL after pod-a clear, got %s", got)
	}
	if got := coordA.SyncOnce(ctx); got != StateNormal {
		t.Fatalf("expected pod-a to stay NORMAL, got %s", got)
	}
	if entry, exists := syncer.entries[manualOverrideMember]; exists && entry.level > 0 {
		t.Fatalf("expected admin:manual cleared in Redis, found %+v", entry)
	}
}

type blockingSyncer struct {
	inner   *memLeaseSyncer
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingSyncer) SyncLease(ctx context.Context, memberID string, state State, ttlMs int64, nowMs int64) (State, error) {
	if memberID == "pod-a" {
		b.once.Do(func() {
			close(b.entered)
			<-b.release
		})
	}
	return b.inner.SyncLease(ctx, memberID, state, ttlMs, nowMs)
}

func TestCoordinatorSyncOnceDoesNotClobberConcurrentSetManual(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	bs := &blockingSyncer{
		inner:   newMemLeaseSyncer(),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	coord := NewCoordinator(CoordinatorConfig{
		ReplicaID: "pod-a",
		Syncer:    bs,
		LeaseTTL:  10 * time.Second,
		NowFunc:   func() time.Time { return now },
	})

	done := make(chan State, 1)
	go func() {
		done <- coord.SyncOnce(context.Background())
	}()

	<-bs.entered
	// While SyncOnce is paused in flight, operator sets manual D2 on the same pod.
	if st, err := coord.SetManual(context.Background(), StateD2, 60*time.Second, "ops", "concurrent"); err != nil || st.EffectiveState != StateD2 {
		t.Fatalf("SetManual D2 failed: st=%+v err=%v", st, err)
	}
	close(bs.release)
	<-done

	if got := coord.State(); got != StateD2 {
		t.Fatalf("stale SyncOnce clobbered concurrent SetManual D2: got %s", got)
	}
}

