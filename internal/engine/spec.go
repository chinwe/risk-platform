package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/chinwe/risk-platform/internal/model"
	"gopkg.in/yaml.v3"
)

type WhenSpec struct {
	Event  string `yaml:"event"`
	Filter string `yaml:"filter"`
}

type RuleScope struct {
	TenantTiers []model.TenantTier `yaml:"tenant_tiers,omitempty"`
	TenantIDs   []string           `yaml:"tenant_ids,omitempty"`
}

func (s RuleScope) IsGlobal() bool {
	return len(s.TenantTiers) == 0 && len(s.TenantIDs) == 0
}

func (s RuleScope) IsSpecificTenant() bool {
	return len(s.TenantIDs) > 0
}

func (s RuleScope) Matches(tier model.TenantTier, tenantID string) bool {
	if len(s.TenantTiers) > 0 {
		matched := false
		for _, t := range s.TenantTiers {
			if t == tier {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(s.TenantIDs) > 0 {
		matched := false
		for _, id := range s.TenantIDs {
			if id == tenantID {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

type RuleTestCase struct {
	Name   string         `yaml:"name"`
	Kind   string         `yaml:"kind"` // hit / miss / boundary
	Given  map[string]any `yaml:"given"`
	Expect model.Effect   `yaml:"expect"`
}

type RuleSpec struct {
	ID               string               `yaml:"id"`
	Name             string               `yaml:"name"`
	Version          int                  `yaml:"version"`
	Status           string               `yaml:"status"`
	Owner            string               `yaml:"owner"`
	Threats          []string             `yaml:"threats"`
	Desc             string               `yaml:"desc"`
	Scope            RuleScope            `yaml:"scope,omitempty"`
	OverridesRule    string               `yaml:"overrides_rule,omitempty"`
	ComplianceFloor  bool                 `yaml:"compliance_floor,omitempty"`
	When             WhenSpec             `yaml:"when"`
	Features         []string             `yaml:"features"`
	Expr             string               `yaml:"expr"`
	Priority         int                  `yaml:"priority"`
	Score            int                  `yaml:"score"`
	Decision         model.Effect         `yaml:"decision"`
	ShortCircuit     bool                 `yaml:"short_circuit"`
	Category         model.ReasonCategory `yaml:"category"`
	EvidenceRequired int                  `yaml:"evidence_required"`
	OnMissing        string               `yaml:"on_missing"`
	Action           []map[string]any     `yaml:"action"`
	Tests            []RuleTestCase       `yaml:"tests"`
}

func (s RuleSpec) Active() bool {
	return s.Status == "active"
}

func LoadRulesFromDir(dir string) ([]RuleSpec, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read rules dir %s: %w", dir, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && (filepath.Ext(e.Name()) == ".yaml" || filepath.Ext(e.Name()) == ".yml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var specs []RuleSpec
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		var spec RuleSpec
		if err := yaml.Unmarshal(raw, &spec); err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		specs = append(specs, spec)
	}
	return specs, nil
}
