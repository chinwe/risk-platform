package engine

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/chinwe/risk-platform/internal/model"
)

type BatchThresholds struct {
	MaxNewRejectRate    float64
	MaxNewChallengeRate float64
}

type LatencySummary struct {
	P50Us int64 `json:"p50Us"`
	P95Us int64 `json:"p95Us"`
	P99Us int64 `json:"p99Us"`
}

type BatchReplayReport struct {
	BaselineVersion   string         `json:"baselineVersion"`
	CandidateVersion  string         `json:"candidateVersion"`
	Total             int            `json:"total"`
	Changed           int            `json:"changed"`
	Transitions       map[string]int `json:"transitions"`
	NewRejectCount    int            `json:"newRejectCount"`
	NewChallengeCount int            `json:"newChallengeCount"`
	NewRejectRate     float64        `json:"newRejectRate"`
	NewChallengeRate  float64        `json:"newChallengeRate"`
	IFCR              float64        `json:"ifcr"`
	ShadowRuleDeltas  map[string]int `json:"shadowRuleDeltas"`
	ActiveRuleDeltas  map[string]int `json:"activeRuleDeltas"`
	Deterministic     bool           `json:"deterministic"`
	Latency           LatencySummary `json:"latency"`
	GatePassed        bool           `json:"gatePassed"`
	GateViolations    []string       `json:"gateViolations"`
}

func BatchReplay(decisions []model.Decision, baseline, candidate *RuleEngine, thresholds BatchThresholds) BatchReplayReport {
	report := BatchReplayReport{
		Total:            len(decisions),
		Transitions:      make(map[string]int),
		ShadowRuleDeltas: make(map[string]int),
		ActiveRuleDeltas: make(map[string]int),
		Deterministic:    true,
		GateViolations:   []string{},
	}
	if baseline != nil && baseline.RuleSet() != nil {
		report.BaselineVersion = baseline.RuleSet().Version
	}
	if candidate != nil && candidate.RuleSet() != nil {
		report.CandidateVersion = candidate.RuleSet().Version
	}

	shadowRaw := make(map[string]int)
	activeRaw := make(map[string]int)
	latencies := make([]int64, 0, len(decisions))

	for _, d := range decisions {
		in := evalInputFromDecision(d)
		baseRes := baseline.Evaluate(in)

		start := time.Now()
		candRes := candidate.Evaluate(in)
		latencies = append(latencies, time.Since(start).Microseconds())

		candRes2 := candidate.Evaluate(in)
		if !sameEvalOutcome(candRes, candRes2) {
			report.Deterministic = false
		}

		if baseRes.Effect != candRes.Effect {
			report.Changed++
			key := fmt.Sprintf("%s->%s", baseRes.Effect, candRes.Effect)
			report.Transitions[key]++
		}
		if baseRes.Effect != model.EffectReject && candRes.Effect == model.EffectReject {
			report.NewRejectCount++
		}
		if baseRes.Effect == model.EffectPass && candRes.Effect == model.EffectChallenge {
			report.NewChallengeCount++
		}

		for _, h := range baseRes.Hits {
			if h.Shadow {
				shadowRaw[h.RuleID]--
			} else {
				activeRaw[h.RuleID]--
			}
		}
		for _, h := range candRes.Hits {
			if h.Shadow {
				shadowRaw[h.RuleID]++
			} else {
				activeRaw[h.RuleID]++
			}
		}
	}

	for id, delta := range shadowRaw {
		if delta != 0 {
			report.ShadowRuleDeltas[id] = delta
		}
	}
	for id, delta := range activeRaw {
		if delta != 0 {
			report.ActiveRuleDeltas[id] = delta
		}
	}

	if report.Total > 0 {
		total := float64(report.Total)
		report.NewRejectRate = float64(report.NewRejectCount) / total
		report.NewChallengeRate = float64(report.NewChallengeCount) / total
		report.IFCR = float64(report.NewRejectCount+report.NewChallengeCount) / total
	}

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	report.Latency = LatencySummary{
		P50Us: percentileUs(latencies, 0.50),
		P95Us: percentileUs(latencies, 0.95),
		P99Us: percentileUs(latencies, 0.99),
	}

	if thresholds.MaxNewRejectRate >= 0 && report.NewRejectRate > thresholds.MaxNewRejectRate {
		report.GateViolations = append(report.GateViolations,
			fmt.Sprintf("new_reject_rate %.4f exceeds max %.4f", report.NewRejectRate, thresholds.MaxNewRejectRate))
	}
	if thresholds.MaxNewChallengeRate >= 0 && report.NewChallengeRate > thresholds.MaxNewChallengeRate {
		report.GateViolations = append(report.GateViolations,
			fmt.Sprintf("new_challenge_rate %.4f exceeds max %.4f", report.NewChallengeRate, thresholds.MaxNewChallengeRate))
	}
	if !report.Deterministic {
		report.GateViolations = append(report.GateViolations, "candidate evaluation is non-deterministic")
	}
	report.GatePassed = len(report.GateViolations) == 0

	return report
}

func sameEvalOutcome(a, b model.EvaluationResult) bool {
	if a.Effect != b.Effect || a.Score != b.Score || len(a.Hits) != len(b.Hits) {
		return false
	}
	for i := range a.Hits {
		if a.Hits[i].RuleID != b.Hits[i].RuleID {
			return false
		}
	}
	return true
}

func percentileUs(sorted []int64, p float64) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func (r BatchReplayReport) RenderMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Batch Replay Report (`%s` -> `%s`)\n\n", r.BaselineVersion, r.CandidateVersion)

	verdict := "PASS"
	if !r.GatePassed || !r.Deterministic {
		verdict = "FAIL"
	}
	fmt.Fprintf(&b, "- **Gate Verdict**: %s\n", verdict)
	fmt.Fprintf(&b, "- **Total Decisions**: %d\n", r.Total)
	fmt.Fprintf(&b, "- **Changed Decisions**: %d\n", r.Changed)
	fmt.Fprintf(&b, "- **New Rejects**: %d (%.4f)\n", r.NewRejectCount, r.NewRejectRate)
	fmt.Fprintf(&b, "- **New Challenges**: %d (%.4f)\n", r.NewChallengeCount, r.NewChallengeRate)
	fmt.Fprintf(&b, "- **iFCR**: %.4f\n", r.IFCR)
	fmt.Fprintf(&b, "- **Deterministic**: %t\n", r.Deterministic)
	fmt.Fprintf(&b, "- **Candidate Latency (us)**: P50=%d, P95=%d, P99=%d\n", r.Latency.P50Us, r.Latency.P95Us, r.Latency.P99Us)

	b.WriteString("\n## Transitions\n")
	if len(r.Transitions) == 0 {
		b.WriteString("- None\n")
	} else {
		keys := sortedMapKeys(r.Transitions)
		for _, k := range keys {
			fmt.Fprintf(&b, "- `%s`: %d\n", k, r.Transitions[k])
		}
	}

	b.WriteString("\n## Active Rule Deltas\n")
	if len(r.ActiveRuleDeltas) == 0 {
		b.WriteString("- None\n")
	} else {
		keys := sortedMapKeys(r.ActiveRuleDeltas)
		for _, k := range keys {
			fmt.Fprintf(&b, "- `%s`: %+d\n", k, r.ActiveRuleDeltas[k])
		}
	}

	b.WriteString("\n## Shadow Rule Deltas\n")
	if len(r.ShadowRuleDeltas) == 0 {
		b.WriteString("- None\n")
	} else {
		keys := sortedMapKeys(r.ShadowRuleDeltas)
		for _, k := range keys {
			fmt.Fprintf(&b, "- `%s`: %+d\n", k, r.ShadowRuleDeltas[k])
		}
	}

	if len(r.GateViolations) > 0 {
		b.WriteString("\n## Gate Violations\n")
		for _, v := range r.GateViolations {
			fmt.Fprintf(&b, "- %s\n", v)
		}
	}

	return b.String()
}

func sortedMapKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
