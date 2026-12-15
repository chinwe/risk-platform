package agentgov

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type spyInvalidator struct {
	calls []string
}

func (s *spyInvalidator) Invalidate(tenantID, subjectID, eventType string) {
	s.calls = append(s.calls, tenantID+"|"+subjectID+"|"+eventType)
}

func TestValidateDelegationChain(t *testing.T) {
	now := int64(1700000000)

	t.Run("empty_chain_valid", func(t *testing.T) {
		got := ValidateDelegationChain(nil, "", 3, now)
		if !got.Valid || got.Depth != 0 || got.ScopeEscalated {
			t.Fatalf("unexpected empty assessment: %+v", got)
		}
	})

	t.Run("valid_attenuated_chain", func(t *testing.T) {
		chain := []DelegationHop{
			{ActorID: "user_1", SubjectID: "user_1", Scopes: []string{"read:cam", "ptz:control", "export:clip"}, IssuedAt: now - 60, ExpiresAt: now + 300},
			{ActorID: "agent_orch", SubjectID: "user_1", Scopes: []string{"read:cam", "ptz:control"}, IssuedAt: now - 30, ExpiresAt: now + 200},
			{ActorID: "agent_ptz", SubjectID: "user_1", Scopes: []string{"ptz:control"}, IssuedAt: now - 10, ExpiresAt: now + 100},
		}
		got := ValidateDelegationChain(chain, "ptz:control", 3, now)
		if !got.Valid || got.Depth != 3 || got.ScopeEscalated || got.MissingScope || got.Expired {
			t.Fatalf("expected valid attenuated chain, got %+v", got)
		}
	})

	t.Run("scope_escalation_detected", func(t *testing.T) {
		chain := []DelegationHop{
			{ActorID: "user_1", SubjectID: "user_1", Scopes: []string{"read:cam"}, IssuedAt: now - 60, ExpiresAt: now + 300},
			{ActorID: "agent_rogue", SubjectID: "user_1", Scopes: []string{"read:cam", "delete:nvr"}, IssuedAt: now - 10, ExpiresAt: now + 200},
		}
		got := ValidateDelegationChain(chain, "read:cam", 3, now)
		if got.Valid || !got.ScopeEscalated || got.Depth != 2 {
			t.Fatalf("expected scope escalation violation, got %+v", got)
		}
	})

	t.Run("max_depth_exceeded", func(t *testing.T) {
		chain := []DelegationHop{
			{ActorID: "h1", SubjectID: "u1", Scopes: []string{"read:cam"}, ExpiresAt: now + 300},
			{ActorID: "h2", SubjectID: "u1", Scopes: []string{"read:cam"}, ExpiresAt: now + 300},
			{ActorID: "h3", SubjectID: "u1", Scopes: []string{"read:cam"}, ExpiresAt: now + 300},
			{ActorID: "h4", SubjectID: "u1", Scopes: []string{"read:cam"}, ExpiresAt: now + 300},
		}
		got := ValidateDelegationChain(chain, "read:cam", 3, now)
		if got.Valid || got.Depth != 4 || got.ScopeEscalated {
			t.Fatalf("expected max depth violation, got %+v", got)
		}
	})

	t.Run("expired_hop_detected", func(t *testing.T) {
		chain := []DelegationHop{
			{ActorID: "h1", SubjectID: "u1", Scopes: []string{"read:cam"}, IssuedAt: now - 120, ExpiresAt: now - 1},
		}
		got := ValidateDelegationChain(chain, "read:cam", 3, now)
		if got.Valid || !got.Expired {
			t.Fatalf("expected expired hop violation, got %+v", got)
		}
	})

	t.Run("missing_required_scope", func(t *testing.T) {
		chain := []DelegationHop{
			{ActorID: "h1", SubjectID: "u1", Scopes: []string{"read:cam"}, ExpiresAt: now + 100},
		}
		got := ValidateDelegationChain(chain, "delete:nvr", 3, now)
		if got.Valid || !got.MissingScope {
			t.Fatalf("expected missing required scope violation, got %+v", got)
		}
	})
}

func TestGovernorHITLLifecycleAndGuards(t *testing.T) {
	now := time.Unix(1700000000, 0)
	inv := &spyInvalidator{}
	gov := NewGovernor(Config{
		Store:       NewMemoryApprovalStore(),
		Invalidator: inv,
		MaxDepth:    3,
		ApprovalTTL: 5 * time.Minute,
		NowFunc:     func() time.Time { return now },
	})
	ctx := context.Background()

	req, err := gov.RequestApproval(ctx, "t_A", "agent_u1", "delete_nvr_footage", "sha256:abc", "incident cleanup")
	if err != nil {
		t.Fatalf("RequestApproval failed: %v", err)
	}
	if !strings.HasPrefix(req.ApprovalID, "hitl_") || len(req.ApprovalID) != len("hitl_")+16 {
		t.Fatalf("unexpected approvalId format: %q", req.ApprovalID)
	}
	if req.Status != StatusPending {
		t.Fatalf("expected PENDING, got %s", req.Status)
	}

	// Self-approval must be rejected.
	if _, err := gov.Approve(ctx, "t_A", req.ApprovalID, "AGENT_U1"); !errors.Is(err, ErrSelfApprovalForbidden) {
		t.Fatalf("expected ErrSelfApprovalForbidden, got %v", err)
	}

	// Before approval, AssessToolCall must report hitlApproved=false.
	depth, escalated, approved, err := gov.AssessToolCall(ctx, "t_A", "agent_u1", map[string]any{
		"toolName": "delete_nvr_footage",
		"argsHash": "sha256:abc",
		"delegationChain": []any{
			map[string]any{"actorId": "u1", "subjectId": "agent_u1", "scopes": []any{"read:cam", "delete:nvr"}, "expiresAt": now.Unix() + 300},
			map[string]any{"actorId": "agent_1", "subjectId": "agent_u1", "scopes": []any{"delete:nvr"}, "expiresAt": now.Unix() + 200},
		},
	})
	if err != nil || depth != 2 || escalated || approved {
		t.Fatalf("unexpected pre-approval assess: depth=%d escalated=%v approved=%v err=%v", depth, escalated, approved, err)
	}

	// Distinct human approver succeeds.
	approvedRec, err := gov.Approve(ctx, "t_A", req.ApprovalID, "sec_ops_1")
	if err != nil {
		t.Fatalf("Approve failed: %v", err)
	}
	if approvedRec.Status != StatusApproved || approvedRec.ApproverID != "sec_ops_1" {
		t.Fatalf("unexpected approved record: %+v", approvedRec)
	}
	if len(inv.calls) == 0 || inv.calls[0] != "t_A|agent_u1|agent.tool_call" {
		t.Fatalf("expected cache invalidation for agent.tool_call, got %v", inv.calls)
	}

	// Double transition must fail with ErrInvalidTransition.
	if _, err := gov.Approve(ctx, "t_A", req.ApprovalID, "sec_ops_2"); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition on second approve, got %v", err)
	}
	if _, err := gov.Deny(ctx, "t_A", req.ApprovalID, "sec_ops_2", "too late"); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition on deny after approve, got %v", err)
	}

	// After approval, AssessToolCall matches by (subject, toolName, argsHash).
	_, _, approved, err = gov.AssessToolCall(ctx, "t_A", "agent_u1", map[string]any{
		"toolName": "delete_nvr_footage",
		"argsHash": "sha256:abc",
	})
	if err != nil || !approved {
		t.Fatalf("expected hitlApproved=true, got approved=%v err=%v", approved, err)
	}

	// Different argsHash must not match.
	_, _, approvedOther, err := gov.AssessToolCall(ctx, "t_A", "agent_u1", map[string]any{
		"toolName": "delete_nvr_footage",
		"argsHash": "sha256:different",
	})
	if err != nil || approvedOther {
		t.Fatalf("expected hitlApproved=false for mismatched argsHash, got approved=%v err=%v", approvedOther, err)
	}

	// Explicit approvalId lookup must match.
	_, _, approvedByID, err := gov.AssessToolCall(ctx, "t_A", "agent_u1", map[string]any{
		"toolName":   "delete_nvr_footage",
		"argsHash":   "sha256:abc",
		"approvalId": req.ApprovalID,
	})
	if err != nil || !approvedByID {
		t.Fatalf("expected hitlApproved=true by approvalId, got approved=%v err=%v", approvedByID, err)
	}

	// Deny flow.
	req2, err := gov.RequestApproval(ctx, "t_A", "agent_u2", "export_all", "sha256:def", "audit")
	if err != nil {
		t.Fatalf("RequestApproval 2 failed: %v", err)
	}
	deniedRec, err := gov.Deny(ctx, "t_A", req2.ApprovalID, "sec_ops_1", "not authorized")
	if err != nil || deniedRec.Status != StatusDenied {
		t.Fatalf("Deny failed: rec=%+v err=%v", deniedRec, err)
	}
	_, _, approvedDenied, err := gov.AssessToolCall(ctx, "t_A", "agent_u2", map[string]any{
		"toolName": "export_all",
		"argsHash": "sha256:def",
	})
	if err != nil || approvedDenied {
		t.Fatalf("expected denied ticket not to approve, got approved=%v err=%v", approvedDenied, err)
	}

	// Expiration guard on transition.
	req3, err := gov.RequestApproval(ctx, "t_A", "agent_u3", "export_all", "sha256:ghi", "expiring")
	if err != nil {
		t.Fatalf("RequestApproval 3 failed: %v", err)
	}
	now = now.Add(10 * time.Minute)
	if _, err := gov.Approve(ctx, "t_A", req3.ApprovalID, "sec_ops_1"); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired after TTL, got %v", err)
	}

	// PrometheusMetrics exposes expected counters.
	metricsText := gov.PrometheusMetrics()
	for _, needle := range []string{
		`risk_agent_gov_total{op="chain_ok"} 1`,
		`risk_agent_gov_total{op="hitl_requested"} 3`,
		`risk_agent_gov_total{op="hitl_approved"} 1`,
		`risk_agent_gov_total{op="hitl_denied"} 1`,
		`risk_agent_gov_total{op="hitl_matched"} 2`,
	} {
		if !strings.Contains(metricsText, needle) {
			t.Fatalf("missing metric %q in:\n%s", needle, metricsText)
		}
	}
}
