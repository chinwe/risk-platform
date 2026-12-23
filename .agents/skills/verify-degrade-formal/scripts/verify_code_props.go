package main

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/model"
)

type leaseEntry struct {
	level    int
	expireMs int64
}

type sharedLeaseSyncer struct {
	mu      sync.Mutex
	entries map[string]leaseEntry
}

func newSharedLeaseSyncer() *sharedLeaseSyncer {
	return &sharedLeaseSyncer{entries: make(map[string]leaseEntry)}
}

func (s *sharedLeaseSyncer) SyncLease(_ context.Context, memberID string, state degrade.State, ttlMs int64, nowMs int64) (degrade.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lvl := state.Level()
	if lvl > 0 && ttlMs > 0 {
		s.entries[memberID] = leaseEntry{level: lvl, expireMs: nowMs + ttlMs}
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
	return degrade.StateFromLevel(maxLvl), nil
}

func main() {
	var failures []string
	fail := func(inv, detail string) {
		failures = append(failures, fmt.Sprintf("[FAIL] %s: %s", inv, detail))
	}

	allStates := []degrade.State{degrade.StateNormal, degrade.StateD1, degrade.StateD2}
	allActions := []model.RiskAction{
		model.ActionEntry,
		model.ActionRead,
		model.ActionWrite,
		model.ActionSensitive,
		model.ActionDeviceAccess,
		model.RiskAction("UNKNOWN"),
	}

	// Exhaustive check: FailClosedUnderDegrade over all (RiskAction, State) pairs.
	for _, st := range allStates {
		if !st.Degraded() {
			continue
		}
		for _, act := range allActions {
			v := degrade.MatrixVerdict(act, st)
			switch act {
			case model.ActionWrite, model.ActionSensitive, model.RiskAction("UNKNOWN"):
				if !v.FailClosed {
					fail("FailClosedUnderDegrade", fmt.Sprintf("action=%s state=%s returned FailClosed=false", act, st))
				}
			case model.ActionEntry:
				if !v.ForceMFA {
					fail("FailClosedUnderDegrade", fmt.Sprintf("action=%s state=%s returned ForceMFA=false", act, st))
				}
			case model.ActionDeviceAccess:
				if st == degrade.StateD2 && !v.FailClosed {
					fail("FailClosedUnderDegrade", fmt.Sprintf("action=%s state=D2 returned FailClosed=false", act))
				}
			}
		}
	}

	// Exhaustive check: LocalDegradeNeverWeakened over all (local, manual, cluster) combinations.
	for _, local := range allStates {
		for _, manual := range allStates {
			for _, cluster := range allStates {
				eff := degrade.StrongestState(degrade.StrongestState(local, manual), cluster)
				if eff.Level() < local.Level() {
					fail("LocalDegradeNeverWeakened", fmt.Sprintf("local=%s manual=%s cluster=%s yielded effective=%s", local, manual, cluster, eff))
				}
			}
		}
	}

	// Exhaustive check: ExpiredClusterCacheFallsBackToLocal over all (local, cluster) pairs.
	for _, local := range allStates {
		for _, cluster := range []degrade.State{degrade.StateD1, degrade.StateD2} {
			now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
			syncer := newSharedLeaseSyncer()
			sm := degrade.NewStateMachine(degrade.Policy{
				ErrorRateThreshold: 0.05,
				P99ThresholdMs:     50,
				EnterHoldMs:        1,
				RecoverHoldMs:      100,
				D1ToD2Ms:           100,
				D2MaxMillis:        200,
			})
			switch local {
			case degrade.StateD1:
				sm.OnSignal(true, 0.5, 100, now.UnixMilli()-10)
				sm.OnSignal(true, 0.5, 100, now.UnixMilli())
			case degrade.StateD2:
				sm.OnSignal(false, 1.0, 500, now.UnixMilli())
			}
			_, _ = syncer.SyncLease(context.Background(), "other-pod", cluster, 10_000, now.UnixMilli())
			coord := degrade.NewCoordinator(degrade.CoordinatorConfig{
				Machine:  sm,
				Syncer:   syncer,
				ReplicaID: "pod-local",
				LeaseTTL: 5 * time.Second,
				NowFunc:  func() time.Time { return now },
			})
			coord.SyncOnce(context.Background())
			now = now.Add(6 * time.Second)
			if got := coord.State(); got != local {
				fail("ExpiredClusterCacheFallsBackToLocal", fmt.Sprintf("local=%s cluster=%s after expiry yielded %s (want %s)", local, cluster, got, local))
			}
		}
	}

	// Real-code replay of the 3-step cross-pod manual clear property: ManualClearNotResurrected.
	{
		now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
		nowFn := func() time.Time { return now }
		syncer := newSharedLeaseSyncer()
		coordA := degrade.NewCoordinator(degrade.CoordinatorConfig{
			ReplicaID: "pod-a",
			Syncer:    syncer,
			LeaseTTL:  10 * time.Second,
			NowFunc:   nowFn,
		})
		coordB := degrade.NewCoordinator(degrade.CoordinatorConfig{
			ReplicaID: "pod-b",
			Syncer:    syncer,
			LeaseTTL:  10 * time.Second,
			NowFunc:   nowFn,
		})
		ctx := context.Background()
		_, _ = coordA.SetManual(ctx, degrade.StateD2, 300*time.Second, "ops", "drill")
		_ = coordB.SyncOnce(ctx)
		_, _ = coordB.SetManual(ctx, degrade.StateNormal, 0, "ops", "clear")
		now = now.Add(2 * time.Second)
		gotA := coordA.SyncOnce(ctx)
		if entry, exists := syncer.entries["admin:manual"]; exists && entry.level > 0 {
			fail("ManualClearNotResurrected", fmt.Sprintf("pod-a SyncOnce resurrected admin:manual (level=%d) after pod-b cleared it to NORMAL", entry.level))
		}
		if gotA != degrade.StateNormal {
			fail("ManualClearNotResurrected", fmt.Sprintf("pod-a did not reconcile to NORMAL after pod-b cleared admin:manual: got %s", gotA))
		}
	}

	if len(failures) == 0 {
		fmt.Println("[CODE_PROPS_OK] all code-level degrade invariants passed")
		return
	}
	for _, line := range failures {
		fmt.Fprintln(os.Stderr, line)
	}
	os.Exit(1)
}
