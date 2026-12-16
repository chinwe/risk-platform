package spaceguard

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestSpaceGuardAssessAndLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	mgr := NewManager(NewMemoryStore(), 2*time.Hour, func() time.Time { return now })

	sameTenant, err := mgr.Assess(ctx, AccessCheck{
		SubjectID:       "user_1",
		SubjectTenantID: "t_cust",
		TargetTenantID:  "t_cust",
		SpaceID:         "sp_1",
		CameraSN:        "cam_01",
		RequiredScope:   "live_view",
	})
	if err != nil {
		t.Fatalf("same tenant assess failed: %v", err)
	}
	if sameTenant.CrossTenant || !sameTenant.GrantValid {
		t.Fatalf("expected same-tenant pass, got %+v", sameTenant)
	}

	emptyTarget, err := mgr.Assess(ctx, AccessCheck{
		SubjectID:       "user_1",
		SubjectTenantID: "t_cust",
		TargetTenantID:  "",
		SpaceID:         "sp_1",
		CameraSN:        "cam_01",
		RequiredScope:   "live_view",
	})
	if err != nil {
		t.Fatalf("empty target assess failed: %v", err)
	}
	if emptyTarget.CrossTenant || !emptyTarget.GrantValid {
		t.Fatalf("expected empty target same-tenant pass, got %+v", emptyTarget)
	}

	denied, err := mgr.Assess(ctx, AccessCheck{
		SubjectID:       "pro_op_1",
		SubjectTenantID: "t_pro",
		TargetTenantID:  "t_cust",
		SpaceID:         "sp_1",
		CameraSN:        "cam_01",
		RequiredScope:   "live_view",
	})
	if err != nil {
		t.Fatalf("cross-tenant without grant failed: %v", err)
	}
	if !denied.CrossTenant || denied.GrantValid {
		t.Fatalf("expected cross-tenant denial without grant, got %+v", denied)
	}

	grant, err := mgr.CreateGrant(ctx, InstallerGrant{
		CustomerTenantID: "t_cust",
		SpaceID:          "sp_1",
		GranteeSubjectID: "pro_op_1",
		GranteeTenantID:  "t_pro",
		Scopes:           []string{"live_view"},
		AllowedCameraSNs: []string{"cam_01", "cam_02"},
	}, 0)
	if err != nil {
		t.Fatalf("CreateGrant failed: %v", err)
	}
	if !strings.HasPrefix(grant.GrantID, "grant_") {
		t.Fatalf("expected generated grant_ prefix, got %q", grant.GrantID)
	}

	allowed, err := mgr.Assess(ctx, AccessCheck{
		SubjectID:       "pro_op_1",
		SubjectTenantID: "t_pro",
		TargetTenantID:  "t_cust",
		SpaceID:         "sp_1",
		CameraSN:        "cam_01",
		RequiredScope:   "live_view",
	})
	if err != nil {
		t.Fatalf("cross-tenant with valid grant failed: %v", err)
	}
	if !allowed.CrossTenant || !allowed.GrantValid || allowed.MatchedGrantID != grant.GrantID {
		t.Fatalf("expected valid grant match, got %+v", allowed)
	}

	scopeMismatch, err := mgr.Assess(ctx, AccessCheck{
		SubjectID:       "pro_op_1",
		SubjectTenantID: "t_pro",
		TargetTenantID:  "t_cust",
		SpaceID:         "sp_1",
		CameraSN:        "cam_01",
		RequiredScope:   "privacy_control",
	})
	if err != nil {
		t.Fatalf("scope mismatch assess failed: %v", err)
	}
	if !scopeMismatch.CrossTenant || scopeMismatch.GrantValid {
		t.Fatalf("expected scope mismatch denial, got %+v", scopeMismatch)
	}

	camMismatch, err := mgr.Assess(ctx, AccessCheck{
		SubjectID:       "pro_op_1",
		SubjectTenantID: "t_pro",
		TargetTenantID:  "t_cust",
		SpaceID:         "sp_1",
		CameraSN:        "cam_99",
		RequiredScope:   "live_view",
	})
	if err != nil {
		t.Fatalf("camera mismatch assess failed: %v", err)
	}
	if !camMismatch.CrossTenant || camMismatch.GrantValid {
		t.Fatalf("expected camera SN whitelist denial, got %+v", camMismatch)
	}

	tenantMismatch, err := mgr.Assess(ctx, AccessCheck{
		SubjectID:       "pro_op_1",
		SubjectTenantID: "t_other_pro",
		TargetTenantID:  "t_cust",
		SpaceID:         "sp_1",
		CameraSN:        "cam_01",
		RequiredScope:   "live_view",
	})
	if err != nil {
		t.Fatalf("tenant mismatch assess failed: %v", err)
	}
	if !tenantMismatch.CrossTenant || tenantMismatch.GrantValid {
		t.Fatalf("expected grantee tenant mismatch denial, got %+v", tenantMismatch)
	}

	now = now.Add(2*time.Hour + time.Second)
	expired, err := mgr.Assess(ctx, AccessCheck{
		SubjectID:       "pro_op_1",
		SubjectTenantID: "t_pro",
		TargetTenantID:  "t_cust",
		SpaceID:         "sp_1",
		CameraSN:        "cam_01",
		RequiredScope:   "live_view",
	})
	if err != nil {
		t.Fatalf("expired grant assess failed: %v", err)
	}
	if !expired.CrossTenant || expired.GrantValid {
		t.Fatalf("expected expired grant denial, got %+v", expired)
	}

	now = time.Unix(1_700_000_000, 0)
	grant2, err := mgr.CreateGrant(ctx, InstallerGrant{
		CustomerTenantID: "t_cust",
		SpaceID:          "sp_1",
		GranteeSubjectID: "pro_op_2",
		Scopes:           []string{"live_view", "privacy_control"},
	}, 30*time.Minute)
	if err != nil {
		t.Fatalf("CreateGrant 2 failed: %v", err)
	}
	revoked, err := mgr.RevokeGrant(ctx, "t_cust", grant2.GrantID)
	if err != nil {
		t.Fatalf("RevokeGrant failed: %v", err)
	}
	if !revoked.Revoked || revoked.RevokedAt != now.Unix() {
		t.Fatalf("expected revoked grant metadata, got %+v", revoked)
	}

	afterRevoke, err := mgr.Assess(ctx, AccessCheck{
		SubjectID:       "pro_op_2",
		SubjectTenantID: "t_pro",
		TargetTenantID:  "t_cust",
		SpaceID:         "sp_1",
		CameraSN:        "cam_01",
		RequiredScope:   "live_view",
	})
	if err != nil {
		t.Fatalf("after revoke assess failed: %v", err)
	}
	if !afterRevoke.CrossTenant || afterRevoke.GrantValid {
		t.Fatalf("expected immediate denial after RevokeGrant, got %+v", afterRevoke)
	}

	metricsOut := mgr.PrometheusMetrics()
	for _, needle := range []string{
		`risk_spaceguard_ops_total{op="grant_created"} 2`,
		`risk_spaceguard_ops_total{op="grant_revoked"} 1`,
		`risk_spaceguard_ops_total{op="cross_tenant_allowed"} 1`,
		`risk_spaceguard_ops_total{op="cross_tenant_denied"} 6`,
	} {
		if !strings.Contains(metricsOut, needle) {
			t.Fatalf("metrics output missing %q:\n%s", needle, metricsOut)
		}
	}
}
