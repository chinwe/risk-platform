package degrade

import (
	"sync"

	"github.com/chinwe/risk-platform/internal/model"
)

type State string

const (
	StateNormal State = "NORMAL"
	StateD1     State = "D1"
	StateD2     State = "D2"
)

func (s State) Degraded() bool {
	return s != StateNormal
}

func (s State) Valid() bool {
	switch s {
	case StateNormal, StateD1, StateD2:
		return true
	default:
		return false
	}
}

func (s State) Level() int {
	switch s {
	case StateNormal:
		return 0
	case StateD1:
		return 1
	case StateD2:
		return 2
	default:
		return -1
	}
}

func StateFromLevel(level int64) State {
	switch level {
	case 1:
		return StateD1
	case 2:
		return StateD2
	default:
		return StateNormal
	}
}

func StrongestState(a, b State) State {
	if b.Level() > a.Level() {
		return b
	}
	if a.Valid() {
		return a
	}
	return StateNormal
}

type Verdict struct {
	FailClosed bool
	ForceMFA   bool
	NeedAudit  bool
	Reason     string
}

func (v Verdict) Allowed() bool { return !v.FailClosed }

// MatrixVerdict evaluates fail-open / fail-closed policy by RiskAction category.
func MatrixVerdict(action model.RiskAction, state State) Verdict {
	if state == StateNormal {
		return Verdict{Reason: "normal"}
	}
	d2 := state == StateD2
	switch action {
	case model.ActionEntry:
		reason := "D1: 登录放行 + 强制 MFA"
		if d2 {
			reason = "D2: 登录放行但强制 MFA（风控不是安全底线，MFA 才是）"
		}
		return Verdict{FailClosed: false, ForceMFA: true, NeedAudit: true, Reason: reason}
	case model.ActionRead:
		reason := "D1: 只读放行 + 全量审计"
		if d2 {
			reason = "D2: 只读放行 + 全量审计"
		}
		return Verdict{FailClosed: false, ForceMFA: false, NeedAudit: true, Reason: reason}
	case model.ActionWrite:
		return Verdict{FailClosed: true, ForceMFA: false, NeedAudit: true, Reason: "写操作在降级期 fail-closed：配置错误的影响不可逆"}
	case model.ActionSensitive:
		return Verdict{FailClosed: true, ForceMFA: false, NeedAudit: true, Reason: "导出/跨租户/批量/分享在降级期 fail-closed"}
	case model.ActionDeviceAccess:
		if d2 {
			return Verdict{FailClosed: true, ForceMFA: false, NeedAudit: true, Reason: "D2: 新设备接入拒绝"}
		}
		return Verdict{FailClosed: false, ForceMFA: false, NeedAudit: true, Reason: "D1: 设备接入放行 + 增强审计"}
	default:
		return Verdict{FailClosed: true, ForceMFA: false, NeedAudit: true, Reason: "未知动作默认 fail-closed"}
	}
}

type Policy struct {
	ErrorRateThreshold float64
	P99ThresholdMs     int64
	EnterHoldMs        int64
	RecoverHoldMs      int64
	D1ToD2Ms           int64
	D2MaxMillis        int64
}

func StandardPolicy() Policy {
	return Policy{
		ErrorRateThreshold: 0.05,
		P99ThresholdMs:     50,
		EnterHoldMs:        30_000,
		RecoverHoldMs:      120_000,
		D1ToD2Ms:           600_000,
		D2MaxMillis:        30 * 60_000,
	}
}

// StateMachine implements time-window hysteresis degradation with D2 hard-cap escalation.
// In multi-replica K8s deployments, wrap this with a Redis/ConfigMap coordinator to share
// state with AuthZ (preventing dual-degrade blind spots).
type StateMachine struct {
	mu               sync.Mutex
	policy           Policy
	state            State
	since            int64
	unhealthySince   int64
	healthySince     int64
	hardCapEscalated bool
}

func NewStateMachine(p Policy) *StateMachine {
	return &StateMachine{
		policy:         p,
		state:          StateNormal,
		unhealthySince: -1,
		healthySince:   -1,
	}
}

func (sm *StateMachine) State() State {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.state
}

func (sm *StateMachine) HardCapEscalated() bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.hardCapEscalated
}

func (sm *StateMachine) OnSignal(deciderAvailable bool, errorRate float64, p99Ms int64, now int64) State {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	healthy := deciderAvailable &&
		errorRate <= sm.policy.ErrorRateThreshold &&
		p99Ms <= sm.policy.P99ThresholdMs

	if healthy {
		if sm.healthySince < 0 {
			sm.healthySince = now
		}
		sm.unhealthySince = -1
	} else {
		if sm.unhealthySince < 0 {
			sm.unhealthySince = now
		}
		sm.healthySince = -1
	}

	switch sm.state {
	case StateNormal:
		if !deciderAvailable {
			sm.transition(StateD2, now)
		} else if !healthy && now-sm.unhealthySince >= sm.policy.EnterHoldMs {
			sm.transition(StateD1, now)
		}
	case StateD1:
		if !deciderAvailable {
			sm.transition(StateD2, now)
		} else if healthy && now-sm.healthySince >= sm.policy.RecoverHoldMs {
			sm.transition(StateNormal, now)
		} else if !healthy && now-sm.since >= sm.policy.D1ToD2Ms {
			sm.transition(StateD2, now)
		}
	case StateD2:
		if healthy && now-sm.healthySince >= sm.policy.RecoverHoldMs {
			sm.transition(StateNormal, now)
		} else if !healthy && now-sm.since >= sm.policy.D2MaxMillis {
			sm.hardCapEscalated = true
		}
	}
	return sm.state
}

func (sm *StateMachine) transition(next State, now int64) {
	sm.state = next
	sm.since = now
	if next != StateD2 {
		sm.hardCapEscalated = false
	}
}
