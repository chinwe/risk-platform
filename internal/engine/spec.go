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

type RuleTestCase struct {
	Name   string         `yaml:"name"`
	Kind   string         `yaml:"kind"` // hit / miss / boundary
	Given  map[string]any `yaml:"given"`
	Expect model.Effect   `yaml:"expect"`
}

type RuleSpec struct {
	ID               string           `yaml:"id"`
	Name             string           `yaml:"name"`
	Version          int              `yaml:"version"`
	Status           string           `yaml:"status"`
	Owner            string           `yaml:"owner"`
	Threats          []string         `yaml:"threats"`
	Desc             string           `yaml:"desc"`
	When             WhenSpec         `yaml:"when"`
	Features         []string         `yaml:"features"`
	Expr             string           `yaml:"expr"`
	Priority         int              `yaml:"priority"`
	Score            int              `yaml:"score"`
	Decision         model.Effect     `yaml:"decision"`
	ShortCircuit     bool             `yaml:"short_circuit"`
	Category         model.ReasonCategory `yaml:"category"`
	EvidenceRequired int              `yaml:"evidence_required"`
	OnMissing        string           `yaml:"on_missing"`
	Action           []map[string]any `yaml:"action"`
	Tests            []RuleTestCase   `yaml:"tests"`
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
