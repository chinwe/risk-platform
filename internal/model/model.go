package model

import (
	"encoding/json"
	"strings"
)

type Effect string

const (
	EffectPass      Effect = "PASS"
	EffectChallenge Effect = "CHALLENGE"
	EffectReview    Effect = "REVIEW"
	EffectReject    Effect = "REJECT"
)

func (e Effect) Strength() int {
	switch e {
	case EffectPass:
		return 0
	case EffectChallenge:
		return 1
	case EffectReview:
		return 2
	case EffectReject:
		return 3
	default:
		return -1
	}
}

func (e Effect) Valid() bool {
	return e.Strength() >= 0
}

func StrongestEffect(a, b Effect) Effect {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	if a.Strength() >= b.Strength() {
		return a
	}
	return b
}

type TenantTier string

const (
	TierConsumer     TenantTier = "consumer"
	TierProInstaller TenantTier = "pro_installer"
	TierEnterprise   TenantTier = "enterprise"
)

func (t TenantTier) Valid() bool {
	switch t {
	case TierConsumer, TierProInstaller, TierEnterprise:
		return true
	default:
		return false
	}
}

type RiskAction string

const (
	ActionEntry        RiskAction = "ENTRY"
	ActionRead         RiskAction = "READ"
	ActionWrite        RiskAction = "WRITE"
	ActionSensitive    RiskAction = "SENSITIVE"
	ActionDeviceAccess RiskAction = "DEVICE_ACCESS"
)

func ClassifyAction(action string) RiskAction {
	a := strings.ToLower(strings.TrimSpace(action))
	if a == "" {
		return ActionWrite
	}
	if a == "auth.login" || a == "auth.mfa" || a == "auth.token.refresh" || a == "session.refresh" {
		return ActionEntry
	}
	if a == "auth.recovery" || a == "auth.mfa.reset" || a == "oauth.device_code" || a == "oauth.consent" || a == "agent.tool_call" {
		return ActionSensitive
	}
	for _, kw := range []string{"export", "batch", "download", "cross_tenant", "share:create", "bulk", "dump"} {
		if strings.Contains(a, kw) {
			return ActionSensitive
		}
	}
	for _, prefix := range []string{
		"device:provision", "device:register", "device:credential",
		"device.provision", "device.register", "device.credential",
	} {
		if strings.HasPrefix(a, prefix) {
			return ActionDeviceAccess
		}
	}
	for _, kw := range []string{":play", ":view", ":list", ":query", ":get", ":read"} {
		if strings.Contains(a, kw) {
			return ActionRead
		}
	}
	return ActionWrite
}

type ReasonCategory string

const (
	ReasonCredentialRisk ReasonCategory = "CREDENTIAL_RISK"
	ReasonDeviceRisk     ReasonCategory = "DEVICE_RISK"
	ReasonVolumeRisk     ReasonCategory = "VOLUME_RISK"
	ReasonGeoRisk        ReasonCategory = "GEO_RISK"
	ReasonPolicy         ReasonCategory = "POLICY"
)

type Subject struct {
	Type       string     `json:"type"`
	ID         string     `json:"id"`
	TenantID   string     `json:"tenantId"`
	TenantTier TenantTier `json:"tenantTier,omitempty"`
}

type Challenge struct {
	Type         string   `json:"type"`
	Method       string   `json:"method,omitempty"`
	Alternatives []string `json:"alternatives,omitempty"`
}

// DecisionView is the strict-whitelist external wire response.
// Internal fields (score, rule hits, feature values) are structurally absent.
type DecisionView struct {
	DecisionID     string         `json:"decisionId"`
	Effect         Effect         `json:"effect"`
	ReasonCategory ReasonCategory `json:"reasonCategory"`
	TTLSec         int            `json:"ttlSec"`
	Challenge      *Challenge     `json:"challenge,omitempty"`
	Obligations    []string       `json:"obligations"`
	Degraded       bool           `json:"degraded"`
	EvaluatedAt    string         `json:"evaluatedAt"`
}

func (v DecisionView) MarshalJSON() ([]byte, error) {
	eff := v.Effect
	if eff == "" {
		eff = EffectPass
	}
	cat := v.ReasonCategory
	if cat == "" {
		cat = ReasonPolicy
	}
	obs := v.Obligations
	if obs == nil {
		obs = []string{}
	}
	wire := struct {
		DecisionID     string         `json:"decisionId"`
		Effect         Effect         `json:"effect"`
		ReasonCategory ReasonCategory `json:"reasonCategory"`
		TTLSec         int            `json:"ttlSec"`
		Challenge      *Challenge     `json:"challenge,omitempty"`
		Obligations    []string       `json:"obligations"`
		Degraded       bool           `json:"degraded"`
		EvaluatedAt    string         `json:"evaluatedAt"`
	}{
		DecisionID:     v.DecisionID,
		Effect:         eff,
		ReasonCategory: cat,
		TTLSec:         v.TTLSec,
		Challenge:      v.Challenge,
		Obligations:    obs,
		Degraded:       v.Degraded,
		EvaluatedAt:    v.EvaluatedAt,
	}
	return json.Marshal(wire)
}

type Hit struct {
	RuleID   string           `json:"ruleId"`
	RuleName string           `json:"ruleName"`
	Version  int              `json:"version"`
	Effect   Effect           `json:"effect"`
	Score    int              `json:"score"`
	Category ReasonCategory   `json:"category"`
	Shadow   bool             `json:"shadow"`
	Actions  []map[string]any `json:"actions,omitempty"`
}

type Skip struct {
	RuleID string `json:"ruleId"`
	Reason string `json:"reason"`
}

type EvaluationResult struct {
	Effect         Effect         `json:"effect"`
	Score          int            `json:"score"`
	ReasonCategory ReasonCategory `json:"reasonCategory"`
	Hits           []Hit          `json:"hits"`
	Skips          []Skip         `json:"skips"`
	Obligations    []string       `json:"obligations,omitempty"`
}

type ShadowEvaluation struct {
	RuleSetVersion string         `json:"ruleSetVersion"`
	Effect         Effect         `json:"effect"`
	Score          int            `json:"score"`
	ReasonCategory ReasonCategory `json:"reasonCategory"`
	Diff           bool           `json:"diff"`
}

type Decision struct {
	DecisionID      string            `json:"decisionId"`
	RequestID       string            `json:"requestId"`
	Subject         Subject           `json:"subject"`
	Action          string            `json:"action"`
	EventType       string            `json:"eventType"`
	Result          EvaluationResult  `json:"result"`
	RuleSetVersion  string            `json:"ruleSetVersion"`
	EngineVersion   string            `json:"engineVersion"`
	Cohort          string            `json:"cohort,omitempty"`
	Shadow          *ShadowEvaluation `json:"shadow,omitempty"`
	FeatureSnapshot map[string]any    `json:"featureSnapshot"`
	EventSnapshot   map[string]any    `json:"eventSnapshot"`
	Degraded        bool              `json:"degraded"`
	DegradeState    string            `json:"degradeState"`
	LatencyMs       int64             `json:"latencyMs"`
	DecidedAtMillis int64             `json:"decidedAtMillis"`
	EvaluatedAt     string            `json:"evaluatedAt"`
}
