package service

import (
	"context"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/feature"
)

func TestWindowFeatureProviderHLLResolution(t *testing.T) {
	now := time.Unix(1700000000, 0)
	store := feature.NewMemoryWindowStore()
	ing := feature.NewIngestor(feature.IngestorConfig{
		Backend: store,
		HLL:     store,
		NowFunc: func() time.Time { return now },
	})

	for i := 1; i <= 3; i++ {
		_, err := ing.Ingest(context.Background(), feature.IngestEvent{
			EventID:        "ev_" + string(rune('0'+i)),
			TenantID:       "t_A",
			SubjectID:      "u_" + string(rune('0'+i)),
			EventType:      "auth.login",
			DistinctGroup:  "203.0.113.0/24",
			DistinctMember: "u_" + string(rune('0'+i)),
		})
		if err != nil {
			t.Fatalf("ingest %d failed: %v", i, err)
		}
	}

	fp := NewWindowFeatureProvider(store, func() time.Time { return now })

	// Without ip24/ip in payload, login_fail_accounts_ip24 is omitted so FallbackChallenge still applies.
	noGroup, err := fp.Fetch(context.Background(), DecideRequest{
		TenantID:  "t_A",
		SubjectID: "u_1",
		EventType: "auth.login",
		Payload:   map[string]any{"result": "fail"},
	})
	if err != nil {
		t.Fatalf("fetch without group failed: %v", err)
	}
	if _, exists := noGroup["login_fail_accounts_ip24"]; exists {
		t.Fatalf("expected login_fail_accounts_ip24 to be omitted when payload has no ip24/ip, got %+v", noGroup)
	}

	// With ip24 in payload, HLL distinct count is returned.
	withGroup, err := fp.Fetch(context.Background(), DecideRequest{
		TenantID:  "t_A",
		SubjectID: "u_1",
		EventType: "auth.login",
		Payload:   map[string]any{"result": "fail", "ip24": "203.0.113.0/24"},
	})
	if err != nil {
		t.Fatalf("fetch with group failed: %v", err)
	}
	if withGroup["login_fail_accounts_ip24"] != int64(3) {
		t.Fatalf("expected login_fail_accounts_ip24=3, got %#v", withGroup["login_fail_accounts_ip24"])
	}

	// Caller-supplied feature overrides HLL count.
	overridden, err := fp.Fetch(context.Background(), DecideRequest{
		TenantID:  "t_A",
		SubjectID: "u_1",
		EventType: "auth.login",
		Payload:   map[string]any{"result": "fail", "ip24": "203.0.113.0/24"},
		Features:  map[string]any{"login_fail_accounts_ip24": 99},
	})
	if err != nil {
		t.Fatalf("fetch with override failed: %v", err)
	}
	if overridden["login_fail_accounts_ip24"] != 99 {
		t.Fatalf("expected caller override 99, got %#v", overridden["login_fail_accounts_ip24"])
	}
}
