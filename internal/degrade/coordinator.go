package degrade

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultLeaseTTL      = 10 * time.Second
	defaultSyncTimeout   = 200 * time.Millisecond
	defaultManualTTL     = 300 * time.Second
	maxManualTTL         = 86400 * time.Second
	manualOverrideMember = "admin:manual"
)

type ClusterLeaseSyncer interface {
	SyncLease(ctx context.Context, memberID string, state State, ttlMs int64, nowMs int64) (State, error)
}

type CoordinatorConfig struct {
	Machine     *StateMachine
	Syncer      ClusterLeaseSyncer
	ReplicaID   string
	LeaseTTL    time.Duration
	SyncTimeout time.Duration
	NowFunc     func() time.Time
}

type CoordinatorStatus struct {
	EffectiveState   State  `json:"effectiveState"`
	LocalState       State  `json:"localState"`
	ClusterState     State  `json:"clusterState"`
	ManualState      State  `json:"manualState,omitempty"`
	ManualExpiresAt  string `json:"manualExpiresAt,omitempty"`
	HardCapEscalated bool   `json:"hardCapEscalated"`
	ReplicaID        string `json:"replicaId"`
	ClusterSynced    bool   `json:"clusterSynced"`
}

type Coordinator struct {
	machine     *StateMachine
	syncer      ClusterLeaseSyncer
	replicaID   string
	leaseTTL    time.Duration
	syncTimeout time.Duration
	nowFunc     func() time.Time

	manualOpMu sync.Mutex

	mu             sync.Mutex
	manualState    State
	manualUntilMs  int64
	manualSynced   bool
	manualGen      uint64
	clusterState   State
	clusterUntilMs int64
	clusterSynced  bool

	syncOK  atomic.Int64
	syncErr atomic.Int64
}

func NewCoordinator(cfg CoordinatorConfig) *Coordinator {
	machine := cfg.Machine
	if machine == nil {
		machine = NewStateMachine(StandardPolicy())
	}
	replicaID := strings.TrimSpace(cfg.ReplicaID)
	if replicaID == "" {
		replicaID = "local"
	}
	leaseTTL := cfg.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = defaultLeaseTTL
	}
	syncTimeout := cfg.SyncTimeout
	if syncTimeout <= 0 {
		syncTimeout = defaultSyncTimeout
	}
	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Coordinator{
		machine:      machine,
		syncer:       cfg.Syncer,
		replicaID:    replicaID,
		leaseTTL:     leaseTTL,
		syncTimeout:  syncTimeout,
		nowFunc:      nowFunc,
		manualState:  StateNormal,
		clusterState: StateNormal,
	}
}

func (c *Coordinator) State() State {
	nowMs := c.nowFunc().UnixMilli()
	local := c.machine.State()

	c.mu.Lock()
	manual := c.activeManualLocked(nowMs)
	cluster := c.activeClusterLocked(nowMs)
	c.mu.Unlock()

	return StrongestState(StrongestState(local, manual), cluster)
}

func (c *Coordinator) SetManual(ctx context.Context, state State, ttl time.Duration, _, _ string) (CoordinatorStatus, error) {
	if !state.Valid() {
		return CoordinatorStatus{}, fmt.Errorf("invalid degrade state %q", state)
	}
	if state != StateNormal {
		if ttl < 0 {
			return CoordinatorStatus{}, fmt.Errorf("manual ttl must be non-negative")
		}
		if ttl == 0 {
			ttl = defaultManualTTL
		}
		if ttl > maxManualTTL {
			return CoordinatorStatus{}, fmt.Errorf("manual ttl exceeds maximum %s", maxManualTTL)
		}
	}

	c.manualOpMu.Lock()
	defer c.manualOpMu.Unlock()

	nowMs := c.nowFunc().UnixMilli()
	var ttlMs int64

	c.mu.Lock()
	c.manualGen++
	if state == StateNormal {
		c.manualState = StateNormal
		c.manualUntilMs = 0
		c.manualSynced = false
		ttlMs = 0
	} else {
		ttlMs = ttl.Milliseconds()
		c.manualState = state
		c.manualUntilMs = nowMs + ttlMs
		c.manualSynced = false
	}
	c.mu.Unlock()

	if c.syncer != nil {
		syncCtx, cancel := context.WithTimeout(ctx, c.syncTimeout)
		clusterState, err := c.syncer.SyncLease(syncCtx, manualOverrideMember, state, ttlMs, nowMs)
		cancel()
		if err != nil {
			c.syncErr.Add(1)
			c.mu.Lock()
			c.clusterSynced = false
			c.mu.Unlock()
		} else {
			c.syncOK.Add(1)
			c.mu.Lock()
			if state != StateNormal {
				c.manualSynced = true
			}
			c.clusterState = clusterState
			c.clusterUntilMs = nowMs + c.leaseTTL.Milliseconds()
			c.clusterSynced = true
			c.mu.Unlock()
		}
	}

	return c.Status(), nil
}

func (c *Coordinator) SyncOnce(ctx context.Context) State {
	if c.syncer == nil {
		return c.State()
	}
	nowMs := c.nowFunc().UnixMilli()
	local := c.machine.State()

	c.mu.Lock()
	startGen := c.manualGen
	c.mu.Unlock()

	syncCtx, cancel := context.WithTimeout(ctx, c.syncTimeout)
	defer cancel()

	clusterState, err := c.syncer.SyncLease(syncCtx, c.replicaID, local, c.leaseTTL.Milliseconds(), nowMs)
	if err != nil {
		c.syncErr.Add(1)
		c.mu.Lock()
		c.clusterSynced = false
		c.mu.Unlock()
		return c.State()
	}

	c.syncOK.Add(1)
	c.mu.Lock()
	// If a concurrent SetManual ran while SyncLease was in flight, do not overwrite its newer state.
	if c.manualGen == startGen {
		manual := c.activeManualLocked(nowMs)
		// Once a manual override was persisted to Redis, Redis is the cluster source of truth:
		// a lower clusterState means another replica cleared or downgraded admin:manual.
		if c.manualSynced && manual.Degraded() && clusterState.Level() < manual.Level() {
			c.manualState = StateNormal
			c.manualUntilMs = 0
			c.manualSynced = false
		}
		c.clusterState = clusterState
		c.clusterUntilMs = nowMs + c.leaseTTL.Milliseconds()
		c.clusterSynced = true
	}
	c.mu.Unlock()

	return c.State()
}

func (c *Coordinator) Status() CoordinatorStatus {
	nowMs := c.nowFunc().UnixMilli()
	local := c.machine.State()
	hardCap := c.machine.HardCapEscalated()

	c.mu.Lock()
	manual := c.activeManualLocked(nowMs)
	manualUntilMs := c.manualUntilMs
	cluster := c.activeClusterLocked(nowMs)
	clusterSynced := c.clusterSynced && nowMs <= c.clusterUntilMs
	c.mu.Unlock()

	status := CoordinatorStatus{
		EffectiveState:   StrongestState(StrongestState(local, manual), cluster),
		LocalState:       local,
		ClusterState:     cluster,
		HardCapEscalated: hardCap,
		ReplicaID:        c.replicaID,
		ClusterSynced:    clusterSynced,
	}
	if manual.Degraded() {
		status.ManualState = manual
		status.ManualExpiresAt = time.UnixMilli(manualUntilMs).UTC().Format(time.RFC3339)
	}
	return status
}

func (c *Coordinator) PrometheusMetrics() string {
	active := c.State()
	stateVal := func(s State) int {
		if active == s {
			return 1
		}
		return 0
	}
	var b strings.Builder
	b.WriteString("# HELP risk_degrade_state Current effective degradation state (1 for active state, 0 otherwise)\n")
	b.WriteString("# TYPE risk_degrade_state gauge\n")
	fmt.Fprintf(&b, "risk_degrade_state{state=\"NORMAL\"} %d\n", stateVal(StateNormal))
	fmt.Fprintf(&b, "risk_degrade_state{state=\"D1\"} %d\n", stateVal(StateD1))
	fmt.Fprintf(&b, "risk_degrade_state{state=\"D2\"} %d\n", stateVal(StateD2))
	b.WriteString("# HELP risk_degrade_sync_total Total cluster degrade lease sync attempts by outcome\n")
	b.WriteString("# TYPE risk_degrade_sync_total counter\n")
	fmt.Fprintf(&b, "risk_degrade_sync_total{outcome=\"ok\"} %d\n", c.syncOK.Load())
	fmt.Fprintf(&b, "risk_degrade_sync_total{outcome=\"error\"} %d\n", c.syncErr.Load())
	return b.String()
}

func (c *Coordinator) activeManualLocked(nowMs int64) State {
	if !c.manualState.Degraded() || c.manualUntilMs <= 0 || nowMs >= c.manualUntilMs {
		c.manualState = StateNormal
		c.manualUntilMs = 0
		c.manualSynced = false
		return StateNormal
	}
	return c.manualState
}

func (c *Coordinator) activeClusterLocked(nowMs int64) State {
	if !c.clusterState.Degraded() || c.clusterUntilMs <= 0 || nowMs > c.clusterUntilMs {
		return StateNormal
	}
	return c.clusterState
}
