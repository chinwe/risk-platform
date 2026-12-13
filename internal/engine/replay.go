package engine

import (
	"fmt"
	"reflect"

	"github.com/chinwe/risk-platform/internal/model"
)

type ReplayResult struct {
	Consistent           bool                   `json:"consistent"`
	ReplayRuleSetVersion string                 `json:"replayRuleSetVersion"`
	Replayed             model.EvaluationResult `json:"replayed"`
	Diffs                []string               `json:"diffs"`
}

type ReplayService struct {
	engine *RuleEngine
}

func NewReplayService(eng *RuleEngine) *ReplayService {
	return &ReplayService{engine: eng}
}

func evalInputFromDecision(d model.Decision) EvalInput {
	payload, _ := d.EventSnapshot["payload"].(map[string]any)
	sid, _ := d.EventSnapshot["sid"].(string)

	return EvalInput{
		EventType:  d.EventType,
		Payload:    payload,
		SID:        sid,
		TenantID:   d.Subject.TenantID,
		TenantTier: d.Subject.TenantTier,
		SubjectID:  d.Subject.ID,
		Features:   d.FeatureSnapshot,
		NowMillis:  d.DecidedAtMillis,
	}
}

func (r *ReplayService) Replay(d model.Decision) ReplayResult {
	replayed := r.engine.Evaluate(evalInputFromDecision(d))
	var diffs []string
	if replayed.Effect != d.Result.Effect {
		diffs = append(diffs, fmt.Sprintf("effect: %s -> %s", d.Result.Effect, replayed.Effect))
	}
	if replayed.Score != d.Result.Score {
		diffs = append(diffs, fmt.Sprintf("score: %d -> %d", d.Result.Score, replayed.Score))
	}
	before := make([]string, len(d.Result.Hits))
	for i, h := range d.Result.Hits {
		before[i] = h.RuleID
	}
	after := make([]string, len(replayed.Hits))
	for i, h := range replayed.Hits {
		after[i] = h.RuleID
	}
	if !reflect.DeepEqual(before, after) {
		diffs = append(diffs, fmt.Sprintf("hits: %v -> %v", before, after))
	}
	rsVer := r.engine.RuleSet().Version
	if rsVer != d.RuleSetVersion {
		diffs = append(diffs, fmt.Sprintf("规则集版本不同：%s -> %s", d.RuleSetVersion, rsVer))
	}
	return ReplayResult{
		Consistent:           len(diffs) == 0,
		ReplayRuleSetVersion: rsVer,
		Replayed:             replayed,
		Diffs:                diffs,
	}
}
