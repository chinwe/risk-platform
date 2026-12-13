package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/model"
)

func main() {
	inputPath := flag.String("input", "", "JSONL file of model.Decision snapshots")
	baselineDir := flag.String("baseline", "", "Baseline rules directory")
	candidateDir := flag.String("candidate", "", "Candidate rules directory")
	maxNewRejectRate := flag.Float64("max-new-reject-rate", 0.005, "Maximum allowed new reject rate (<0 disables)")
	maxNewChallengeRate := flag.Float64("max-new-challenge-rate", 0.05, "Maximum allowed new challenge rate (<0 disables)")
	format := flag.String("format", "markdown", "Output format: markdown or json")
	outputPath := flag.String("output", "", "Optional file path to write JSON report")
	flag.Parse()

	if *inputPath == "" || *baselineDir == "" || *candidateDir == "" {
		fmt.Fprintln(os.Stderr, "usage: risk-replay --input FILE --baseline DIR --candidate DIR [--max-new-reject-rate 0.005] [--max-new-challenge-rate 0.05] [--format markdown|json] [--output FILE]")
		os.Exit(2)
	}
	if *format != "markdown" && *format != "json" {
		fmt.Fprintf(os.Stderr, "invalid --format %q: must be markdown or json\n", *format)
		os.Exit(2)
	}

	decisions, err := loadDecisionsJSONL(*inputPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load input error:", err)
		os.Exit(2)
	}

	sandbox, err := engine.NewSafeExpressions(engine.StandardJitter())
	if err != nil {
		fmt.Fprintln(os.Stderr, "init cel sandbox error:", err)
		os.Exit(2)
	}
	compiler, err := engine.NewRuleCompiler(sandbox)
	if err != nil {
		fmt.Fprintln(os.Stderr, "init rule compiler error:", err)
		os.Exit(2)
	}

	baseEng, err := compileEngineFromDir(compiler, sandbox, *baselineDir, "baseline")
	if err != nil {
		fmt.Fprintln(os.Stderr, "baseline compile error:", err)
		os.Exit(2)
	}
	candEng, err := compileEngineFromDir(compiler, sandbox, *candidateDir, "candidate")
	if err != nil {
		fmt.Fprintln(os.Stderr, "candidate compile error:", err)
		os.Exit(2)
	}

	report := engine.BatchReplay(decisions, baseEng, candEng, engine.BatchThresholds{
		MaxNewRejectRate:    *maxNewRejectRate,
		MaxNewChallengeRate: *maxNewChallengeRate,
	})

	jsonBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "marshal report error:", err)
		os.Exit(2)
	}

	if *outputPath != "" {
		if err := os.WriteFile(*outputPath, append(jsonBytes, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write output error:", err)
			os.Exit(2)
		}
	}

	if *format == "json" {
		fmt.Println(string(jsonBytes))
	} else {
		fmt.Print(report.RenderMarkdown())
	}

	if report.GatePassed && report.Deterministic {
		os.Exit(0)
	}
	os.Exit(1)
}

func compileEngineFromDir(compiler *engine.RuleCompiler, sandbox *engine.SafeExpressions, dir, fallbackVersion string) (*engine.RuleEngine, error) {
	specs, err := engine.LoadRulesFromDir(dir)
	if err != nil {
		return nil, err
	}
	ver := filepath.Base(filepath.Clean(dir))
	if ver == "" || ver == "." || ver == string(filepath.Separator) {
		ver = fallbackVersion
	}
	rs, err := compiler.CompileAll(ver, specs)
	if err != nil {
		return nil, err
	}
	return engine.NewRuleEngine(rs, sandbox, nil), nil
}

func loadDecisionsJSONL(path string) ([]model.Decision, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var decisions []model.Decision
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var d model.Decision
		if err := json.Unmarshal([]byte(line), &d); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		decisions = append(decisions, d)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return decisions, nil
}
