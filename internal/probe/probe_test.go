package probe

import "testing"

func TestDemoCatchesThreePlantedDefectsWithZeroFalsePositives(t *testing.T) {
	rep, err := RunDemo("")
	if err != nil {
		t.Fatalf("RunDemo: %v", err)
	}
	if rep.EndpointsFound != 5 || len(rep.Uncovered) != 0 {
		t.Fatalf("expected 5 endpoints and 0 uncovered, got %d / %d", rep.EndpointsFound, len(rep.Uncovered))
	}
	if !rep.HasHighOrCritical() {
		t.Fatalf("expected HIGH/CRITICAL defects")
	}
	var pass, vuln, leak int
	for _, r := range rep.Results {
		switch r.Verdict {
		case VerdictPass:
			pass++
		case VerdictVulnerable:
			vuln++
		case VerdictExistenceLeak:
			leak++
		}
	}
	if pass != 2 || vuln != 2 || leak != 1 {
		t.Fatalf("expected 2 PASS, 2 VULNERABLE, 1 EXISTENCE_LEAK; got pass=%d vuln=%d leak=%d\n%s",
			pass, vuln, leak, rep.RenderMarkdown())
	}
}
