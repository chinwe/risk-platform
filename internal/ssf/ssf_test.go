package ssf

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestAudienceUnmarshalStringAndArray(t *testing.T) {
	var single struct {
		Aud Audience `json:"aud"`
	}
	if err := json.Unmarshal([]byte(`{"aud":"https://risk-service.local/v1/signals/ssf"}`), &single); err != nil {
		t.Fatalf("unmarshal string aud: %v", err)
	}
	if len(single.Aud) != 1 || single.Aud[0] != "https://risk-service.local/v1/signals/ssf" {
		t.Fatalf("unexpected single aud: %v", single.Aud)
	}

	var multi struct {
		Aud Audience `json:"aud"`
	}
	if err := json.Unmarshal([]byte(`{"aud":["https://a.example","https://b.example"]}`), &multi); err != nil {
		t.Fatalf("unmarshal array aud: %v", err)
	}
	if len(multi.Aud) != 2 || multi.Aud[1] != "https://b.example" {
		t.Fatalf("unexpected array aud: %v", multi.Aud)
	}
}

func TestReceiverRoutesAllCAEPEvents(t *testing.T) {
	secret := []byte("test-ssf-secret")
	sink := NewMemoryActionSink()
	rx := NewReceiver(Config{
		AllowedIssuers:   []string{"https://idp.example.com"},
		ExpectedAudience: "https://risk-service.local/v1/signals/ssf",
		Verifier:         HS256Verifier{Secret: secret},
		Sink:             sink,
	})

	now := int64(1700000000)
	cases := []struct {
		name        string
		jti         string
		subID       *SubjectID
		events      map[string]map[string]any
		wantActions []ActionType
		wantSub     string
	}{
		{
			name:  "session-revoked",
			jti:   "jti-1",
			subID: &SubjectID{Format: "iss_sub", Iss: "https://idp.example.com", Sub: "u-1"},
			events: map[string]map[string]any{
				EventSessionRevoked: {"event_timestamp": now},
			},
			wantActions: []ActionType{ActionForceLogout, ActionRevokeTicket},
			wantSub:     "u-1",
		},
		{
			name:  "credential-change",
			jti:   "jti-2",
			subID: &SubjectID{Format: "email", Email: "alice@example.com"},
			events: map[string]map[string]any{
				EventCredentialChange: {"credential_type": "password", "change_type": "revoke"},
			},
			wantActions: []ActionType{ActionForceLogout, ActionRevokeTicket},
		},
		{
			name: "token-claims-change-event-subject-fallback",
			jti:  "jti-3",
			events: map[string]map[string]any{
				EventTokenClaimsChange: {
					"subject": map[string]any{"format": "opaque", "id": "u-fallback", "tenant_id": "t_A"},
				},
			},
			wantActions: []ActionType{ActionRevokeTicket},
		},
		{
			name:  "assurance-level-change",
			jti:   "jti-4",
			subID: &SubjectID{Format: "opaque", ID: "u-4"},
			events: map[string]map[string]any{
				EventAssuranceLevelChange: {"current_level": "nist-aal1", "previous_level": "nist-aal2"},
			},
			wantActions: []ActionType{ActionRequireMFA},
		},
		{
			name:  "device-compliance-not-compliant",
			jti:   "jti-5",
			subID: &SubjectID{Format: "opaque", ID: "dev-1"},
			events: map[string]map[string]any{
				EventDeviceComplianceChange: {"current_status": "not-compliant", "previous_status": "compliant"},
			},
			wantActions: []ActionType{ActionForceLogout},
		},
		{
			name:  "device-compliance-other-status",
			jti:   "jti-6",
			subID: &SubjectID{Format: "opaque", ID: "dev-2"},
			events: map[string]map[string]any{
				EventDeviceComplianceChange: {"current_status": "compliant"},
			},
			wantActions: []ActionType{ActionRequireMFA},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := SignHS256(SETClaims{
				Iss:    "https://idp.example.com",
				Iat:    now,
				Jti:    tc.jti,
				Aud:    Audience{"https://risk-service.local/v1/signals/ssf"},
				SubID:  tc.subID,
				Events: tc.events,
			}, secret)
			if err != nil {
				t.Fatalf("sign SET: %v", err)
			}
			res, derr := rx.Ingest(context.Background(), tok, now+10)
			if derr != nil {
				t.Fatalf("unexpected delivery error: %v", derr)
			}
			if res.Duplicate || res.JTI != tc.jti {
				t.Fatalf("unexpected result: %+v", res)
			}
			if len(res.Actions) != len(tc.wantActions) {
				t.Fatalf("actions len: got %d, want %d (%+v)", len(res.Actions), len(tc.wantActions), res.Actions)
			}
			for i, want := range tc.wantActions {
				if res.Actions[i].Action != want {
					t.Fatalf("action[%d]: got %q, want %q", i, res.Actions[i].Action, want)
				}
			}
			if tc.name == "token-claims-change-event-subject-fallback" {
				if res.Actions[0].Subject.ID != "u-fallback" || res.Actions[0].Subject.TenantID != "t_A" {
					t.Fatalf("expected event-level subject fallback, got %+v", res.Actions[0].Subject)
				}
			}
		})
	}

	metrics := rx.PrometheusMetrics()
	for _, want := range []string{
		`risk_ssf_signals_total{event_type="session-revoked",outcome="accepted"} 1`,
		`risk_ssf_signals_total{event_type="credential-change",outcome="accepted"} 1`,
		`risk_ssf_signals_total{event_type="token-claims-change",outcome="accepted"} 1`,
		`risk_ssf_signals_total{event_type="assurance-level-change",outcome="accepted"} 1`,
		`risk_ssf_signals_total{event_type="device-compliance-change",outcome="accepted"} 2`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("metrics missing %q:\n%s", want, metrics)
		}
	}
}

func TestReceiverRejectionsAndIdempotentDedup(t *testing.T) {
	secret := []byte("test-ssf-secret")
	sink := NewMemoryActionSink()
	rx := NewReceiver(Config{
		AllowedIssuers:   []string{"https://idp.example.com"},
		ExpectedAudience: "https://risk-service.local/v1/signals/ssf",
		MaxSkewSec:       60,
		JTITTLSec:        120,
		Verifier:         HS256Verifier{Secret: secret},
		Sink:             sink,
	})
	now := int64(1700000000)

	validClaims := SETClaims{
		Iss:   "https://idp.example.com",
		Iat:   now,
		Jti:   "jti-dedup-1",
		Aud:   Audience{"https://risk-service.local/v1/signals/ssf"},
		SubID: &SubjectID{Format: "opaque", ID: "u-9"},
		Events: map[string]map[string]any{
			EventSessionRevoked: {"reason": "admin_revoke"},
		},
	}

	badSigTok, _ := SignHS256(validClaims, []byte("wrong-secret"))
	if _, derr := rx.Ingest(context.Background(), badSigTok, now); derr == nil || derr.Err != ErrAuthenticationFailed {
		t.Fatalf("expected authentication_failed, got %+v", derr)
	}

	wrongIss := validClaims
	wrongIss.Iss = "https://evil.example.com"
	wrongIssTok, _ := SignHS256(wrongIss, secret)
	if _, derr := rx.Ingest(context.Background(), wrongIssTok, now); derr == nil || derr.Err != ErrInvalidIssuer {
		t.Fatalf("expected invalid_issuer, got %+v", derr)
	}

	wrongAud := validClaims
	wrongAud.Aud = Audience{"https://other-service.local/ssf"}
	wrongAudTok, _ := SignHS256(wrongAud, secret)
	if _, derr := rx.Ingest(context.Background(), wrongAudTok, now); derr == nil || derr.Err != ErrInvalidAudience {
		t.Fatalf("expected invalid_audience, got %+v", derr)
	}

	staleIat := validClaims
	staleIat.Iat = now - 600
	staleTok, _ := SignHS256(staleIat, secret)
	if _, derr := rx.Ingest(context.Background(), staleTok, now); derr == nil || derr.Err != ErrInvalidRequest {
		t.Fatalf("expected invalid_request on stale iat, got %+v", derr)
	}

	unsupportedEv := validClaims
	unsupportedEv.Events = map[string]map[string]any{"https://example.com/unknown-event": {}}
	unsupportedTok, _ := SignHS256(unsupportedEv, secret)
	if _, derr := rx.Ingest(context.Background(), unsupportedTok, now); derr == nil || derr.Err != ErrInvalidRequest {
		t.Fatalf("expected invalid_request on unsupported event, got %+v", derr)
	}

	validTok, _ := SignHS256(validClaims, secret)
	res1, derr := rx.Ingest(context.Background(), validTok, now)
	if derr != nil || res1.Duplicate || len(res1.Actions) != 2 {
		t.Fatalf("first ingest failed: res=%+v err=%v", res1, derr)
	}
	res2, derr := rx.Ingest(context.Background(), validTok, now+30)
	if derr != nil || !res2.Duplicate || len(res2.Actions) != 0 {
		t.Fatalf("second ingest should be duplicate without actions: res=%+v err=%v", res2, derr)
	}
	if len(sink.Actions()) != 2 {
		t.Fatalf("sink should only have 2 actions after duplicate, got %d", len(sink.Actions()))
	}

	metrics := rx.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_ssf_signals_total{event_type="session-revoked",outcome="duplicate"} 1`) {
		t.Fatalf("expected duplicate metric == 1:\n%s", metrics)
	}
	if !strings.Contains(metrics, `risk_ssf_signals_total{event_type="unknown",outcome="rejected"} 1`) {
		t.Fatalf("expected rejected unknown metric == 1:\n%s", metrics)
	}
}
