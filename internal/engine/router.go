package engine

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/chinwe/risk-platform/internal/model"
)

type RoutingMode string

const (
	ModePrimaryOnly RoutingMode = "primary_only"
	ModeShadow      RoutingMode = "shadow"
	ModeCanary      RoutingMode = "canary"
)

func (m RoutingMode) Valid() bool {
	return m == ModePrimaryOnly || m == ModeShadow || m == ModeCanary
}

type PolicyRoutingState struct {
	Mode              RoutingMode `json:"mode"`
	PrimaryVersion    string      `json:"primaryVersion,omitempty"`
	CandidateVersion  string      `json:"candidateVersion,omitempty"`
	CanaryBasisPoints int         `json:"canaryBasisPoints"`
	ShadowNonCanary   bool        `json:"shadowNonCanary"`
	Revision          int64       `json:"revision"`
	UpdatedAt         string      `json:"updatedAt,omitempty"`
}

type PolicyRoutingStore interface {
	Save(ctx context.Context, state PolicyRoutingState) error
	Load(ctx context.Context) (PolicyRoutingState, bool, error)
}

type PolicySnapshot struct {
	Primary           *RuleSet
	Candidate         *RuleSet
	Mode              RoutingMode
	CanaryBasisPoints int
	ShadowNonCanary   bool
	Revision          int64
	UpdatedAt         string
}

type RouteResult struct {
	Live          model.EvaluationResult
	LiveVersion   string
	Cohort        string
	Shadow        *model.EvaluationResult
	ShadowVersion string
	ShadowDiff    bool
}

func DeterministicBucket(tenantID, subjectID, sid string) int {
	key := sid
	if tenantID != "" || subjectID != "" {
		key = tenantID + "\x00" + subjectID
	}
	sum := sha256.Sum256([]byte(key))
	return int(binary.BigEndian.Uint32(sum[:4]) % 10000)
}

type routeKey struct {
	cohort  string
	version string
}

type shadowEvalKey struct {
	outcome        string
	primaryVersion string
	shadowVersion  string
}

type shadowDiffKey struct {
	from           string
	to             string
	primaryVersion string
	shadowVersion  string
}

type PolicyRouter struct {
	snapshot atomic.Pointer[PolicySnapshot]
	engine   *RuleEngine

	mu            sync.RWMutex
	routeCounters map[routeKey]*atomic.Int64
	shadowEvals   map[shadowEvalKey]*atomic.Int64
	shadowDiffs   map[shadowDiffKey]*atomic.Int64

	reloadSuccess  atomic.Int64
	reloadRejected atomic.Int64
}

func NewPolicyRouter(eng *RuleEngine) *PolicyRouter {
	r := &PolicyRouter{
		engine:        eng,
		routeCounters: make(map[routeKey]*atomic.Int64),
		shadowEvals:   make(map[shadowEvalKey]*atomic.Int64),
		shadowDiffs:   make(map[shadowDiffKey]*atomic.Int64),
	}
	var primary *RuleSet
	if eng != nil {
		primary = eng.RuleSet()
	}
	r.snapshot.Store(&PolicySnapshot{
		Primary: primary,
		Mode:    ModePrimaryOnly,
	})
	return r
}

func (r *PolicyRouter) Snapshot() *PolicySnapshot {
	return r.snapshot.Load()
}

func (r *PolicyRouter) Swap(snap *PolicySnapshot) error {
	if snap == nil || snap.Primary == nil {
		return errors.New("policy snapshot requires non-nil primary ruleset")
	}
	if !snap.Mode.Valid() {
		return fmt.Errorf("invalid routing mode %q", snap.Mode)
	}
	if snap.CanaryBasisPoints < 0 || snap.CanaryBasisPoints > 10000 {
		return fmt.Errorf("canary basis points %d out of range [0, 10000]", snap.CanaryBasisPoints)
	}
	if (snap.Mode == ModeShadow || snap.Mode == ModeCanary) && snap.Candidate == nil {
		return fmt.Errorf("routing mode %q requires non-nil candidate ruleset", snap.Mode)
	}
	cp := *snap
	r.snapshot.Store(&cp)
	if r.engine != nil {
		r.engine.SwapRuleSet(cp.Primary)
	}
	return nil
}

func (r *PolicyRouter) ApplyRoutingState(state PolicyRoutingState) (bool, error) {
	cur := r.snapshot.Load()
	if cur == nil || cur.Primary == nil {
		return false, errors.New("policy router has no primary ruleset")
	}
	if state.Revision > 0 && cur.Revision > 0 && state.Revision <= cur.Revision {
		return false, nil
	}
	if state.Revision == 0 &&
		cur.Mode == state.Mode &&
		cur.CanaryBasisPoints == state.CanaryBasisPoints &&
		cur.ShadowNonCanary == state.ShadowNonCanary &&
		cur.UpdatedAt == state.UpdatedAt {
		return false, nil
	}
	if state.PrimaryVersion != "" && cur.Primary.Version != state.PrimaryVersion {
		return false, fmt.Errorf("unknown primary ruleset version %q (local=%q)", state.PrimaryVersion, cur.Primary.Version)
	}
	candidate := cur.Candidate
	if state.CandidateVersion != "" {
		if candidate == nil || candidate.Version != state.CandidateVersion {
			if cur.Primary.Version == state.CandidateVersion {
				candidate = cur.Primary
			} else {
				return false, fmt.Errorf("unknown candidate ruleset version %q", state.CandidateVersion)
			}
		}
	}
	next := &PolicySnapshot{
		Primary:           cur.Primary,
		Candidate:         candidate,
		Mode:              state.Mode,
		CanaryBasisPoints: state.CanaryBasisPoints,
		ShadowNonCanary:   state.ShadowNonCanary,
		Revision:          state.Revision,
		UpdatedAt:         state.UpdatedAt,
	}
	if err := r.Swap(next); err != nil {
		return false, err
	}
	return true, nil
}

func (r *PolicyRouter) RecordReload(success bool) {
	if success {
		r.reloadSuccess.Add(1)
	} else {
		r.reloadRejected.Add(1)
	}
}

func (r *PolicyRouter) Evaluate(in EvalInput) RouteResult {
	snap := r.snapshot.Load()
	if snap == nil || snap.Primary == nil {
		return RouteResult{
			Live: model.EvaluationResult{
				Effect:         model.EffectPass,
				ReasonCategory: model.ReasonPolicy,
			},
			Cohort: "primary",
		}
	}

	if snap.Mode == ModePrimaryOnly || snap.Candidate == nil {
		live := r.engine.evaluateWith(snap.Primary, in, true)
		r.incRoute("primary", snap.Primary.Version)
		return RouteResult{
			Live:        live,
			LiveVersion: snap.Primary.Version,
			Cohort:      "primary",
		}
	}

	if snap.Mode == ModeShadow {
		live := r.engine.evaluateWith(snap.Primary, in, true)
		r.incRoute("primary", snap.Primary.Version)
		shadow := r.engine.evaluateWith(snap.Candidate, in, false)
		diff := shadow.Effect != live.Effect || shadow.ReasonCategory != live.ReasonCategory
		r.recordShadow(live, shadow, snap.Primary.Version, snap.Candidate.Version, diff)
		return RouteResult{
			Live:          live,
			LiveVersion:   snap.Primary.Version,
			Cohort:        "primary",
			Shadow:        &shadow,
			ShadowVersion: snap.Candidate.Version,
			ShadowDiff:    diff,
		}
	}

	bucket := DeterministicBucket(in.TenantID, in.SubjectID, in.SID)
	if bucket < snap.CanaryBasisPoints {
		live := r.engine.evaluateWith(snap.Candidate, in, true)
		r.incRoute("canary", snap.Candidate.Version)
		return RouteResult{
			Live:        live,
			LiveVersion: snap.Candidate.Version,
			Cohort:      "canary",
		}
	}

	live := r.engine.evaluateWith(snap.Primary, in, true)
	r.incRoute("primary", snap.Primary.Version)
	res := RouteResult{
		Live:        live,
		LiveVersion: snap.Primary.Version,
		Cohort:      "primary",
	}
	if snap.ShadowNonCanary {
		shadow := r.engine.evaluateWith(snap.Candidate, in, false)
		diff := shadow.Effect != live.Effect || shadow.ReasonCategory != live.ReasonCategory
		r.recordShadow(live, shadow, snap.Primary.Version, snap.Candidate.Version, diff)
		res.Shadow = &shadow
		res.ShadowVersion = snap.Candidate.Version
		res.ShadowDiff = diff
	}
	return res
}

func (r *PolicyRouter) incRoute(cohort, version string) {
	k := routeKey{cohort: cohort, version: version}
	r.mu.RLock()
	c, ok := r.routeCounters[k]
	r.mu.RUnlock()
	if ok {
		c.Add(1)
		return
	}
	r.mu.Lock()
	c, ok = r.routeCounters[k]
	if !ok {
		c = &atomic.Int64{}
		r.routeCounters[k] = c
	}
	r.mu.Unlock()
	c.Add(1)
}

func (r *PolicyRouter) recordShadow(live, shadow model.EvaluationResult, primaryVer, shadowVer string, diff bool) {
	outcome := "match"
	if diff {
		outcome = "diff"
	}
	ek := shadowEvalKey{outcome: outcome, primaryVersion: primaryVer, shadowVersion: shadowVer}
	r.mu.RLock()
	ec, ok := r.shadowEvals[ek]
	r.mu.RUnlock()
	if !ok {
		r.mu.Lock()
		ec, ok = r.shadowEvals[ek]
		if !ok {
			ec = &atomic.Int64{}
			r.shadowEvals[ek] = ec
		}
		r.mu.Unlock()
	}
	ec.Add(1)

	if !diff {
		return
	}
	dk := shadowDiffKey{
		from:           string(live.Effect),
		to:             string(shadow.Effect),
		primaryVersion: primaryVer,
		shadowVersion:  shadowVer,
	}
	r.mu.RLock()
	dc, ok := r.shadowDiffs[dk]
	r.mu.RUnlock()
	if !ok {
		r.mu.Lock()
		dc, ok = r.shadowDiffs[dk]
		if !ok {
			dc = &atomic.Int64{}
			r.shadowDiffs[dk] = dc
		}
		r.mu.Unlock()
	}
	dc.Add(1)
}

func (r *PolicyRouter) PrometheusMetrics() string {
	r.mu.RLock()
	routeLines := make([]string, 0, len(r.routeCounters))
	for k, c := range r.routeCounters {
		routeLines = append(routeLines, fmt.Sprintf("risk_policy_route_total{cohort=%q,version=%q} %d\n", k.cohort, k.version, c.Load()))
	}
	shadowEvalLines := make([]string, 0, len(r.shadowEvals))
	for k, c := range r.shadowEvals {
		shadowEvalLines = append(shadowEvalLines, fmt.Sprintf("risk_shadow_eval_total{outcome=%q,primary_version=%q,shadow_version=%q} %d\n", k.outcome, k.primaryVersion, k.shadowVersion, c.Load()))
	}
	shadowDiffLines := make([]string, 0, len(r.shadowDiffs))
	for k, c := range r.shadowDiffs {
		shadowDiffLines = append(shadowDiffLines, fmt.Sprintf("risk_shadow_diff_total{from=%q,to=%q,primary_version=%q,shadow_version=%q} %d\n", k.from, k.to, k.primaryVersion, k.shadowVersion, c.Load()))
	}
	r.mu.RUnlock()

	sort.Strings(routeLines)
	sort.Strings(shadowEvalLines)
	sort.Strings(shadowDiffLines)

	var b strings.Builder
	b.WriteString("# HELP risk_policy_route_total Total routed policy evaluations by cohort and ruleset version\n")
	b.WriteString("# TYPE risk_policy_route_total counter\n")
	for _, line := range routeLines {
		b.WriteString(line)
	}
	b.WriteString("# HELP risk_shadow_eval_total Total shadow policy evaluations by outcome and ruleset versions\n")
	b.WriteString("# TYPE risk_shadow_eval_total counter\n")
	for _, line := range shadowEvalLines {
		b.WriteString(line)
	}
	b.WriteString("# HELP risk_shadow_diff_total Total shadow policy evaluation diffs by effect transition and ruleset versions\n")
	b.WriteString("# TYPE risk_shadow_diff_total counter\n")
	for _, line := range shadowDiffLines {
		b.WriteString(line)
	}
	b.WriteString("# HELP risk_policy_reload_total Total policy hot-reload attempts by outcome\n")
	b.WriteString("# TYPE risk_policy_reload_total counter\n")
	fmt.Fprintf(&b, "risk_policy_reload_total{outcome=\"success\"} %d\n", r.reloadSuccess.Load())
	fmt.Fprintf(&b, "risk_policy_reload_total{outcome=\"rejected\"} %d\n", r.reloadRejected.Load())
	return b.String()
}
