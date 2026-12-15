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

func TestClassifyActionPostLoginDegradePolicy(t *testing.T) {
	sensitiveActions := []string{
		"auth.recovery",
		"auth.mfa.reset",
		"oauth.consent",
		"oauth.device_code",
		"agent.tool_call",
	}
	for _, act := range sensitiveActions {
		got := model.ClassifyAction(act)
		if got != model.ActionSensitive {
			t.Fatalf("ClassifyAction(%q) = %s, want %s", act, got, model.ActionSensitive)
		}
		for _, st := range []State{StateD1, StateD2} {
			if v := MatrixVerdict(got, st); !v.FailClosed {
				t.Fatalf("action %q in %s must fail-closed, got %+v", act, st, v)
			}
		}
	}

	if got := model.ClassifyAction("session.refresh"); got != model.ActionEntry {
		t.Fatalf("ClassifyAction(%q) = %s, want %s", "session.refresh", got, model.ActionEntry)
	}
}

func TestClassifyActionDeviceAccessDegradePolicy(t *testing.T) {
	deviceActions := []string{
		"device.credential_auth",
		"device.provision",
		"device.register",
		"device:provision",
		"device:register",
		"device:credential",
	}
	for _, act := range deviceActions {
		got := model.ClassifyAction(act)
		if got != model.ActionDeviceAccess {
			t.Fatalf("ClassifyAction(%q) = %s, want %s", act, got, model.ActionDeviceAccess)
		}
	}

	if v := MatrixVerdict(model.ActionDeviceAccess, StateD1); v.FailClosed || !v.NeedAudit {
		t.Fatalf("DEVICE_ACCESS in D1 should allow with audit, got %+v", v)
	}
	if v := MatrixVerdict(model.ActionDeviceAccess, StateD2); !v.FailClosed || !v.NeedAudit {
		t.Fatalf("DEVICE_ACCESS in D2 must fail-closed with audit, got %+v", v)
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

	if s := sm.OnSignal(true, 0.20, 80, 0); s != StateNormal {
		t.Fatalf("expected NORMAL on first unhealthy tick, got %s", s)
	}
	if s := sm.OnSignal(true, 0.20, 80, 15); s != StateD1 {
		t.Fatalf("expected D1, got %s", s)
	}
	if s := sm.OnSignal(true, 0.20, 80, 70); s != StateD2 {
		t.Fatalf("expected D2, got %s", s)
	}
	sm.OnSignal(false, 1.0, 500, 180)
	if !sm.HardCapEscalated() {
		t.Fatalf("expected hardCapEscalated=true after D2MaxMillis")
	}
	sm.OnSignal(true, 0.01, 10, 200)
	if sm.State() != StateD2 {
		t.Fatalf("should stay D2 before recoverHoldMs")
	}
	if s := sm.OnSignal(true, 0.01, 10, 225); s != StateNormal {
		t.Fatalf("expected NORMAL after sustained recovery, got %s", s)
	}
}
