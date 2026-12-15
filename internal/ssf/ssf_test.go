package ssf

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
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

func TestReceiverRoutesAllCAEPAndRISCEvents(t *testing.T) {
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
		{
			name:  "risc-account-compromised",
			jti:   "jti-7",
			subID: &SubjectID{Format: "opaque", ID: "u-comp", TenantID: "t_A"},
			events: map[string]map[string]any{
				EventAccountCompromised: {"reason": "infostealer_detected"},
			},
			wantActions: []ActionType{ActionForceLogout, ActionRevokeTicket},
		},
		{
			name:  "risc-account-credential-change-required",
			jti:   "jti-8",
			subID: &SubjectID{Format: "opaque", ID: "u-cred", TenantID: "t_A"},
			events: map[string]map[string]any{
				EventAccountCredChangeRequired: {"reason": "breach_password_reuse"},
			},
			wantActions: []ActionType{ActionForceLogout, ActionRequireMFA},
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
		`risk_ssf_signals_total{event_type="account-compromised",outcome="accepted"} 1`,
		`risk_ssf_signals_total{event_type="account-credential-change-required",outcome="accepted"} 1`,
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

func TestAsymmetricVerifierRS256AndES256(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}

	rsaJWK, err := JWKFromPublicKey("rsa-k1", &rsaPriv.PublicKey)
	if err != nil {
		t.Fatalf("rsa JWK: %v", err)
	}
	ecJWK, err := JWKFromPublicKey("ec-k1", &ecPriv.PublicKey)
	if err != nil {
		t.Fatalf("ec JWK: %v", err)
	}

	verifier := AsymmetricVerifier{
		Keys: StaticKeySetProvider{Keys: []JWK{rsaJWK, ecJWK}},
	}
	now := int64(1700000000)
	claims := SETClaims{
		Iss:   "https://idp.example.com",
		Iat:   now,
		Jti:   "jti-asym-1",
		Aud:   Audience{"https://risk-service.local/v1/signals/ssf"},
		SubID: &SubjectID{Format: "opaque", ID: "u-asym", TenantID: "t_A"},
		Events: map[string]map[string]any{
			EventAccountCompromised: {"reason": "credential_leak"},
		},
	}

	rsTok, err := SignRS256(claims, "rsa-k1", rsaPriv)
	if err != nil {
		t.Fatalf("SignRS256: %v", err)
	}
	gotRS, derr := verifier.Verify(rsTok)
	if derr != nil || gotRS.Jti != "jti-asym-1" {
		t.Fatalf("Verify RS256 failed: claims=%+v err=%v", gotRS, derr)
	}

	claims.Jti = "jti-asym-2"
	esTok, err := SignES256(claims, "ec-k1", ecPriv)
	if err != nil {
		t.Fatalf("SignES256: %v", err)
	}
	gotES, derr := verifier.Verify(esTok)
	if derr != nil || gotES.Jti != "jti-asym-2" {
		t.Fatalf("Verify ES256 failed: claims=%+v err=%v", gotES, derr)
	}

	// Tampered signature rejected
	parts := strings.Split(esTok, ".")
	badSig := base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	if _, derr := verifier.Verify(parts[0] + "." + parts[1] + "." + badSig); derr == nil || derr.Err != ErrAuthenticationFailed {
		t.Fatalf("expected authentication_failed on tampered ES256 sig, got %+v", derr)
	}

	// alg=none rejected
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"secevent+jwt"}`))
	if _, derr := verifier.Verify(noneHdr + "." + parts[1] + ".AAAA"); derr == nil || derr.Err != ErrAuthenticationFailed {
		t.Fatalf("expected authentication_failed on alg=none, got %+v", derr)
	}

	// HS256 algorithm confusion rejected
	hsTok, err := SignHS256(claims, []byte("secret"))
	if err != nil {
		t.Fatalf("SignHS256: %v", err)
	}
	if _, derr := verifier.Verify(hsTok); derr == nil || derr.Err != ErrAuthenticationFailed {
		t.Fatalf("expected authentication_failed on HS256 confusion, got %+v", derr)
	}

	// <2048-bit RSA key rejected
	smallRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate 1024-bit RSA key: %v", err)
	}
	smallJWK, err := JWKFromPublicKey("rsa-small", &smallRSA.PublicKey)
	if err != nil {
		t.Fatalf("small JWK: %v", err)
	}
	smallVerifier := AsymmetricVerifier{Keys: StaticKeySetProvider{Keys: []JWK{smallJWK}}}
	smallHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"rsa-small"}`))
	if _, derr := smallVerifier.Verify(smallHdr + "." + parts[1] + "." + parts[2]); derr == nil || derr.Err != ErrAuthenticationFailed {
		t.Fatalf("expected authentication_failed for <2048-bit RSA key, got %+v", derr)
	}
}

func TestMemorySignalStoreMonotonicityAndTTL(t *testing.T) {
	store := NewMemorySignalStore()
	ctx := context.Background()
	now := int64(1700000000)

	if err := store.SetSignal(ctx, "t_A", "u_1", SignalCAEPChallenge, 60, now); err != nil {
		t.Fatalf("SetSignal CAEP: %v", err)
	}
	lvl, err := store.GetSignal(ctx, "t_A", "u_1", now+10)
	if err != nil || lvl != SignalCAEPChallenge {
		t.Fatalf("expected SignalCAEPChallenge, got %q err=%v", lvl, err)
	}

	// Escalate to RISC compromised
	if err := store.SetSignal(ctx, "t_A", "u_1", SignalRISCCompromised, 60, now+10); err != nil {
		t.Fatalf("SetSignal RISC: %v", err)
	}
	// Lower-severity CAEP must NOT downgrade active RISC
	if err := store.SetSignal(ctx, "t_A", "u_1", SignalCAEPChallenge, 60, now+20); err != nil {
		t.Fatalf("SetSignal CAEP after RISC: %v", err)
	}
	lvl, err = store.GetSignal(ctx, "t_A", "u_1", now+30)
	if err != nil || lvl != SignalRISCCompromised {
		t.Fatalf("expected monotonic SignalRISCCompromised, got %q err=%v", lvl, err)
	}

	// Expired returns SignalNone
	lvl, err = store.GetSignal(ctx, "t_A", "u_1", now+200)
	if err != nil || lvl != SignalNone {
		t.Fatalf("expected SignalNone after TTL expiry, got %q err=%v", lvl, err)
	}
}

type mockInvalidator struct {
	mu    sync.Mutex
	calls []string
}

func (m *mockInvalidator) Invalidate(tenantID, subjectID, eventType string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, tenantID+"|"+subjectID+"|"+eventType)
}

func TestSignalStoreSinkAndCacheInvalidation(t *testing.T) {
	store := NewMemorySignalStore()
	inv := &mockInvalidator{}
	sink := &SignalStoreSink{
		Store:       store,
		TTLSec:      120,
		Invalidator: inv,
	}
	now := int64(1700000000)
	err := sink.Emit(context.Background(), RevocationAction{
		Action:     ActionForceLogout,
		EventType:  EventAccountCompromised,
		JTI:        "jti-sink-1",
		Issuer:     "https://idp.example.com",
		Subject:    SubjectID{ID: "u_42", TenantID: "t_A"},
		ReceivedAt: now,
	})
	if err != nil {
		t.Fatalf("SignalStoreSink.Emit: %v", err)
	}
	lvl, err := store.GetSignal(context.Background(), "t_A", "u_42", now+10)
	if err != nil || lvl != SignalRISCCompromised {
		t.Fatalf("expected SignalRISCCompromised, got %q err=%v", lvl, err)
	}
	if len(inv.calls) != 3 {
		t.Fatalf("expected 3 cache invalidations, got %v", inv.calls)
	}
}

type capturePublisher struct {
	mu     sync.Mutex
	events []RevocationEvent
	keys   []string
}

func (p *capturePublisher) Publish(_ context.Context, partitionKey string, ev RevocationEvent) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = append(p.keys, partitionKey)
	p.events = append(p.events, ev)
	return nil
}

func TestAsyncEventBusSinkPublishAndGracefulDrain(t *testing.T) {
	pub := &capturePublisher{}
	bus := NewAsyncEventBusSink(pub, 16)

	for i := 0; i < 5; i++ {
		if err := bus.Emit(context.Background(), RevocationAction{
			Action:     ActionForceLogout,
			EventType:  EventSessionRevoked,
			JTI:        "jti-bus",
			Issuer:     "https://idp.example.com",
			Subject:    SubjectID{Sub: "u_bus", TenantID: "t_A"},
			ReceivedAt: 1700000000,
		}); err != nil {
			t.Fatalf("Emit: %v", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := bus.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	pub.mu.Lock()
	gotCount := len(pub.events)
	gotKey := ""
	if gotCount > 0 {
		gotKey = pub.keys[0]
	}
	pub.mu.Unlock()

	if gotCount != 5 {
		t.Fatalf("expected 5 drained events, got %d", gotCount)
	}
	if gotKey != "t_A:u_bus" {
		t.Fatalf("expected partitionKey t_A:u_bus, got %q", gotKey)
	}
	metrics := bus.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_ssf_eventbus_total{outcome="published"} 5`) {
		t.Fatalf("unexpected bus metrics:\n%s", metrics)
	}
}
