package degrade

import (
	"testing"

	"github.com/chinwe/risk-platform/internal/model"
)

func TestDegradeMatrixFailClosedPolicy(t *testing.T) {
	if v := MatrixVerdict(model.ActionEntry, StateD2); v.FailClosed || !v.ForceMFA {
		t.Fatalf("ENTRY in D2 should allow with force MFA, got %+v", v)
	}
	if v := MatrixVerdict(model.ActionSensitive, StateD1); !v.FailClosed {
		t.Fatalf("SENSITIVE in D1 must fail-closed, got %+v", v)
	}
	if v := MatrixVerdict(model.ActionWrite, StateD1); !v.FailClosed {
		t.Fatalf("WRITE in D1 must fail-closed, got %+v", v)
	}
	if v := MatrixVerdict(model.ActionRead, StateD2); v.FailClosed || !v.NeedAudit {
		t.Fatalf("READ in D2 should fail-open with full audit, got %+v", v)
	}
}

func TestDegradeStateMachineHysteresisAndHardCap(t *testing.T) {
	sm := NewStateMachine(Policy{
		ErrorRateThreshold: 0.05,
		P99ThresholdMs:     50,
		EnterHoldMs:        10,
		RecoverHoldMs:      20,
		D1ToD2Ms:           50,
		D2MaxMillis:        100,
	})

	// Brief spike does not trigger D1
	if s := sm.OnSignal(true, 0.20, 80, 0); s != StateNormal {
		t.Fatalf("expected NORMAL on first unhealthy tick, got %s", s)
	}
	// Sustained unhealthy >= enterHoldMs -> D1
	if s := sm.OnSignal(true, 0.20, 80, 15); s != StateD1 {
		t.Fatalf("expected D1, got %s", s)
	}
	// Sustained unhealthy >= d1ToD2Ms -> D2
	if s := sm.OnSignal(true, 0.20, 80, 70); s != StateD2 {
		t.Fatalf("expected D2, got %s", s)
	}
	// Exceeding D2 hard cap triggers escalation
	sm.OnSignal(false, 1.0, 500, 180)
	if !sm.HardCapEscalated() {
		t.Fatalf("expected hardCapEscalated=true after D2MaxMillis")
	}
	// Recovery requires sustained healthy >= recoverHoldMs
	sm.OnSignal(true, 0.01, 10, 200)
	if sm.State() != StateD2 {
		t.Fatalf("should stay D2 before recoverHoldMs")
	}
	if s := sm.OnSignal(true, 0.01, 10, 225); s != StateNormal {
		t.Fatalf("expected NORMAL after sustained recovery, got %s", s)
	}
}
