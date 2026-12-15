package jwks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/ssf"
)

func mustTestECJWK(t *testing.T, kid string) ssf.JWK {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	jwk, err := ssf.JWKFromPublicKey(kid, &priv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}
	return jwk
}

func TestProviderCacheHitRotationAndCooldownDoS(t *testing.T) {
	k1 := mustTestECJWK(t, "kid-1")
	k2 := mustTestECJWK(t, "kid-2")

	var mu sync.Mutex
	currentKeys := []ssf.JWK{k1}
	var fetches atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		mu.Lock()
		ks := ssf.JWKS{Keys: append([]ssf.JWK(nil), currentKeys...)}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ks)
	}))
	defer srv.Close()

	now := time.Unix(1700000000, 0)
	prov, err := NewProvider(Config{
		URL:             srv.URL,
		CacheTTL:        5 * time.Minute,
		RefreshCooldown: 30 * time.Second,
		HTTPClient:      srv.Client(),
		NowFunc:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	// First lookup triggers fetch
	got, err := prov.LookupKey(context.Background(), "https://idp.example.com", "kid-1")
	if err != nil || got.Kid != "kid-1" {
		t.Fatalf("first lookup failed: got=%+v err=%v", got, err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected 1 fetch, got %d", fetches.Load())
	}

	// Second lookup hits cache without fetching
	got, err = prov.LookupKey(context.Background(), "https://idp.example.com", "kid-1")
	if err != nil || got.Kid != "kid-1" {
		t.Fatalf("cached lookup failed: got=%+v err=%v", got, err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected still 1 fetch after cache hit, got %d", fetches.Load())
	}

	// Unknown kid during cooldown does NOT hit IdP
	now = now.Add(10 * time.Second)
	for i := 0; i < 3; i++ {
		if _, err := prov.LookupKey(context.Background(), "https://idp.example.com", "unknown-dos-kid"); err == nil {
			t.Fatal("expected error for unknown kid during cooldown")
		}
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected cooldown to block IdP fetches, got %d", fetches.Load())
	}

	// Rotate key on IdP and advance past cooldown
	mu.Lock()
	currentKeys = []ssf.JWK{k1, k2}
	mu.Unlock()
	now = now.Add(30 * time.Second)

	got, err = prov.LookupKey(context.Background(), "https://idp.example.com", "kid-2")
	if err != nil || got.Kid != "kid-2" {
		t.Fatalf("rotated key lookup failed: got=%+v err=%v", got, err)
	}
	if fetches.Load() != 2 {
		t.Fatalf("expected 2 fetches after rotation refresh, got %d", fetches.Load())
	}

	metrics := prov.PrometheusMetrics()
	for _, want := range []string{
		`risk_ssf_jwks_fetch_total{outcome="hit"} 1`,
		`risk_ssf_jwks_fetch_total{outcome="miss_refresh"} 2`,
		`risk_ssf_jwks_fetch_total{outcome="cooldown_skip"} 3`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("metrics missing %q:\n%s", want, metrics)
		}
	}
}

func TestProviderStaticFile(t *testing.T) {
	k1 := mustTestECJWK(t, "static-k1")
	raw, err := json.Marshal(ssf.JWKS{Keys: []ssf.JWK{k1}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	file := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatalf("write static jwks: %v", err)
	}

	prov, err := NewProvider(Config{StaticFile: file})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	got, err := prov.LookupKey(context.Background(), "", "static-k1")
	if err != nil || got.Kid != "static-k1" {
		t.Fatalf("static lookup failed: got=%+v err=%v", got, err)
	}
}
