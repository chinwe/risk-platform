package dbsc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordingInvalidator struct {
	mu    sync.Mutex
	calls []string
}

func (r *recordingInvalidator) Invalidate(tenantID, subjectID, eventType string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, tenantID+"|"+subjectID+"|"+eventType)
}

func TestThumbprintDeterministicRFC7638(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	ecJWK, err := JWKFromPublicKey("k1", &ecPriv.PublicKey)
	if err != nil {
		t.Fatalf("jwk from ec: %v", err)
	}
	t1, err := Thumbprint(ecJWK)
	if err != nil {
		t.Fatalf("thumbprint ec: %v", err)
	}
	ecJWKOtherMeta := ecJWK
	ecJWKOtherMeta.Kid = "different-kid"
	ecJWKOtherMeta.Alg = ""
	ecJWKOtherMeta.Use = ""
	t2, err := Thumbprint(ecJWKOtherMeta)
	if err != nil {
		t.Fatalf("thumbprint ec meta: %v", err)
	}
	if t1 == "" || t1 != t2 {
		t.Fatalf("expected deterministic EC thumbprint ignoring kid/alg/use, got %q vs %q", t1, t2)
	}

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	rsaJWK, err := JWKFromPublicKey("r1", &rsaPriv.PublicKey)
	if err != nil {
		t.Fatalf("jwk from rsa: %v", err)
	}
	rt1, err := Thumbprint(rsaJWK)
	if err != nil {
		t.Fatalf("thumbprint rsa: %v", err)
	}
	rsaJWK.Kid = "r2"
	rt2, err := Thumbprint(rsaJWK)
	if err != nil {
		t.Fatalf("thumbprint rsa 2: %v", err)
	}
	if rt1 == "" || rt1 != rt2 || rt1 == t1 {
		t.Fatalf("expected deterministic distinct RSA thumbprint, got %q vs %q", rt1, rt2)
	}

	if _, err := Thumbprint(JWK{Kty: "OKP"}); err == nil {
		t.Fatal("expected error for unsupported JWK kty")
	}
}

func TestVerifierES256AndRS256Lifecycle(t *testing.T) {
	now := time.Unix(1700000000, 0)
	inv := &recordingInvalidator{}
	v := NewVerifier(Config{
		Store:        NewMemoryStore(),
		Invalidator:  inv,
		SessionTTL:   time.Hour,
		ChallengeTTL: 2 * time.Minute,
		NowFunc:      func() time.Time { return now },
	})

	ctx := context.Background()
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	ecJWK, err := JWKFromPublicKey("ec-1", &ecPriv.PublicKey)
	if err != nil {
		t.Fatalf("ec jwk: %v", err)
	}

	ch1, err := v.IssueChallenge(ctx, "t_A", "sess_1", "u_1")
	if err != nil {
		t.Fatalf("IssueChallenge failed: %v", err)
	}
	if ch1.Nonce == "" || ch1.ExpiresAt != now.Unix()+120 {
		t.Fatalf("unexpected challenge: %+v", ch1)
	}

	proofReg, err := SignProofES256(&ecJWK, ecPriv, ch1.Nonce, "https://risk.local", now.Unix())
	if err != nil {
		t.Fatalf("SignProofES256: %v", err)
	}
	sess, err := v.RegisterSession(ctx, "t_A", "sess_1", "u_1", proofReg, "https://risk.local")
	if err != nil {
		t.Fatalf("RegisterSession ES256 failed: %v", err)
	}
	if sess.JKT == "" || sess.SessionID != "sess_1" || sess.SubjectID != "u_1" {
		t.Fatalf("unexpected bound session: %+v", sess)
	}

	// Single-use challenge replay must be rejected.
	if _, err := v.RegisterSession(ctx, "t_A", "sess_1", "u_1", proofReg, "https://risk.local"); !errors.Is(err, ErrChallengeReplayOrExpired) {
		t.Fatalf("expected ErrChallengeReplayOrExpired on replay, got %v", err)
	}

	// VerifyProof with fresh challenge.
	ch2, err := v.IssueChallenge(ctx, "t_A", "sess_1", "u_1")
	if err != nil {
		t.Fatalf("IssueChallenge 2 failed: %v", err)
	}
	proofVerify, err := SignProofES256(nil, ecPriv, ch2.Nonce, "https://risk.local", now.Unix())
	if err != nil {
		t.Fatalf("SignProofES256 verify: %v", err)
	}
	verified, err := v.VerifyProof(ctx, "t_A", "sess_1", proofVerify, "https://risk.local")
	if err != nil {
		t.Fatalf("VerifyProof failed: %v", err)
	}
	if verified.JKT != sess.JKT {
		t.Fatalf("expected JKT %q, got %q", sess.JKT, verified.JKT)
	}
	// Replay of VerifyProof challenge must be rejected.
	if _, err := v.VerifyProof(ctx, "t_A", "sess_1", proofVerify, "https://risk.local"); !errors.Is(err, ErrChallengeReplayOrExpired) {
		t.Fatalf("expected ErrChallengeReplayOrExpired on verify replay, got %v", err)
	}

	// Wrong key must be rejected.
	otherPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ch3, _ := v.IssueChallenge(ctx, "t_A", "sess_1", "u_1")
	wrongProof, _ := SignProofES256(nil, otherPriv, ch3.Nonce, "https://risk.local", now.Unix())
	if _, err := v.VerifyProof(ctx, "t_A", "sess_1", wrongProof, "https://risk.local"); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("expected ErrInvalidProof for wrong key, got %v", err)
	}

	// RevokeSession removes binding and invalidates cache.
	if err := v.RevokeSession(ctx, "t_A", "sess_1", "u_1"); err != nil {
		t.Fatalf("RevokeSession failed: %v", err)
	}
	ch4, _ := v.IssueChallenge(ctx, "t_A", "sess_1", "u_1")
	afterRevokeProof, _ := SignProofES256(nil, ecPriv, ch4.Nonce, "https://risk.local", now.Unix())
	if _, err := v.VerifyProof(ctx, "t_A", "sess_1", afterRevokeProof, "https://risk.local"); !errors.Is(err, ErrSessionNotBound) {
		t.Fatalf("expected ErrSessionNotBound after revoke, got %v", err)
	}

	// RS256 register + verify.
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	rsaJWK, err := JWKFromPublicKey("rsa-1", &rsaPriv.PublicKey)
	if err != nil {
		t.Fatalf("rsa jwk: %v", err)
	}
	chRSA, _ := v.IssueChallenge(ctx, "t_A", "sess_rsa", "u_2")
	rsaRegProof, err := SignProofRS256(&rsaJWK, rsaPriv, chRSA.Nonce, "", now.Unix())
	if err != nil {
		t.Fatalf("SignProofRS256: %v", err)
	}
	rsaSess, err := v.RegisterSession(ctx, "t_A", "sess_rsa", "u_2", rsaRegProof, "")
	if err != nil {
		t.Fatalf("RegisterSession RS256 failed: %v", err)
	}
	chRSAVerify, _ := v.IssueChallenge(ctx, "t_A", "sess_rsa", "u_2")
	rsaVerifyProof, _ := SignProofRS256(nil, rsaPriv, chRSAVerify.Nonce, "", now.Unix())
	if _, err := v.VerifyProof(ctx, "t_A", "sess_rsa", rsaVerifyProof, ""); err != nil {
		t.Fatalf("VerifyProof RS256 failed: %v", err)
	}
	if rsaSess.JKT == "" {
		t.Fatal("expected non-empty RS256 JKT")
	}

	metrics := v.PrometheusMetrics()
	for _, label := range []string{`op="challenge"`, `op="register"`, `op="verify"`, `op="revoke"`, `op="replay_blocked"`, `op="invalid"`} {
		if !strings.Contains(metrics, label) {
			t.Fatalf("expected metric %s in %s", label, metrics)
		}
	}
	if len(inv.calls) < 4 {
		t.Fatalf("expected cache invalidation calls on register/revoke, got %v", inv.calls)
	}
}

func TestVerifierRejectsAlgNoneAndExpiredTTLs(t *testing.T) {
	now := time.Unix(1700000000, 0)
	v := NewVerifier(Config{
		Store:        NewMemoryStore(),
		SessionTTL:   10 * time.Minute,
		ChallengeTTL: 60 * time.Second,
		NowFunc:      func() time.Time { return now },
	})
	ctx := context.Background()
	ch, _ := v.IssueChallenge(ctx, "t_A", "sess_exp", "u_1")

	// Craft alg=none token.
	hdr, _ := json.Marshal(map[string]any{"alg": "none", "typ": "dbsc+jwt"})
	claims, _ := json.Marshal(map[string]any{"jti": ch.Nonce, "iat": now.Unix()})
	algNoneJWT := base64.RawURLEncoding.EncodeToString(hdr) + "." +
		base64.RawURLEncoding.EncodeToString(claims) + ".sig"
	if _, err := v.RegisterSession(ctx, "t_A", "sess_exp", "u_1", algNoneJWT, ""); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("expected ErrInvalidProof for alg=none, got %v", err)
	}

	// Register valid session, then advance time past session TTL.
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecJWK, _ := JWKFromPublicKey("k1", &ecPriv.PublicKey)
	proof, _ := SignProofES256(&ecJWK, ecPriv, ch.Nonce, "", now.Unix())
	if _, err := v.RegisterSession(ctx, "t_A", "sess_exp", "u_1", proof, ""); err != nil {
		t.Fatalf("register failed: %v", err)
	}

	// Advance time past challenge TTL for a fresh challenge.
	ch2, _ := v.IssueChallenge(ctx, "t_A", "sess_exp", "u_1")
	now = now.Add(61 * time.Second)
	proof2, _ := SignProofES256(nil, ecPriv, ch2.Nonce, "", now.Unix())
	if _, err := v.VerifyProof(ctx, "t_A", "sess_exp", proof2, ""); !errors.Is(err, ErrChallengeReplayOrExpired) {
		t.Fatalf("expected ErrChallengeReplayOrExpired for expired challenge, got %v", err)
	}

	// Advance time past session TTL.
	now = now.Add(15 * time.Minute)
	ch3, _ := v.IssueChallenge(ctx, "t_A", "sess_exp", "u_1")
	proof3, _ := SignProofES256(nil, ecPriv, ch3.Nonce, "", now.Unix())
	if _, err := v.VerifyProof(ctx, "t_A", "sess_exp", proof3, ""); !errors.Is(err, ErrSessionNotBound) {
		t.Fatalf("expected ErrSessionNotBound after session TTL expiry, got %v", err)
	}
}
