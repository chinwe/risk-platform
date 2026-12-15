package jwks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chinwe/risk-platform/internal/ssf"
)

const maxJWKSBodyBytes = 1 << 20 // 1 MiB

type Config struct {
	URL             string
	StaticFile      string
	CacheTTL        time.Duration
	RefreshCooldown time.Duration
	HTTPClient      *http.Client
	NowFunc         func() time.Time
}

type Provider struct {
	url             string
	staticFile      string
	cacheTTL        time.Duration
	refreshCooldown time.Duration
	httpClient      *http.Client
	nowFunc         func() time.Time

	refreshMu   sync.Mutex
	mu          sync.RWMutex
	keys        map[string]ssf.JWK
	allKeys     []ssf.JWK
	loaded      bool
	lastRefresh time.Time
	expiresAt   time.Time

	hitCount          atomic.Int64
	missRefreshCount  atomic.Int64
	cooldownSkipCount atomic.Int64
	errCount          atomic.Int64
}

func NewProvider(cfg Config) (*Provider, error) {
	url := strings.TrimSpace(cfg.URL)
	staticFile := strings.TrimSpace(cfg.StaticFile)
	if url == "" && staticFile == "" {
		return nil, errors.New("jwks provider requires URL or StaticFile")
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = 5 * time.Minute
	}
	cooldown := cfg.RefreshCooldown
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Provider{
		url:             url,
		staticFile:      staticFile,
		cacheTTL:        cacheTTL,
		refreshCooldown: cooldown,
		httpClient:      client,
		nowFunc:         nowFunc,
		keys:            make(map[string]ssf.JWK),
	}, nil
}

func (p *Provider) LookupKey(ctx context.Context, _ string, kid string) (ssf.JWK, error) {
	now := p.nowFunc()

	p.mu.RLock()
	if p.loaded && now.Before(p.expiresAt) {
		if k, ok := p.findKeyLocked(kid); ok {
			p.mu.RUnlock()
			p.hitCount.Add(1)
			return k, nil
		}
	}
	p.mu.RUnlock()

	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()

	now = p.nowFunc()
	p.mu.RLock()
	if p.loaded && now.Before(p.expiresAt) {
		if k, ok := p.findKeyLocked(kid); ok {
			p.mu.RUnlock()
			p.hitCount.Add(1)
			return k, nil
		}
		if !p.lastRefresh.IsZero() && now.Sub(p.lastRefresh) < p.refreshCooldown {
			p.mu.RUnlock()
			p.cooldownSkipCount.Add(1)
			return ssf.JWK{}, fmt.Errorf("jwks kid %q not found (cooldown active)", kid)
		}
	}
	p.mu.RUnlock()

	ks, err := p.fetch(ctx)
	if err != nil {
		p.errCount.Add(1)
		return ssf.JWK{}, err
	}

	byKid := make(map[string]ssf.JWK, len(ks.Keys))
	for _, k := range ks.Keys {
		if k.Kid != "" {
			byKid[k.Kid] = k
		}
	}

	p.mu.Lock()
	p.keys = byKid
	p.allKeys = append([]ssf.JWK(nil), ks.Keys...)
	p.loaded = true
	p.lastRefresh = now
	p.expiresAt = now.Add(p.cacheTTL)
	k, ok := p.findKeyLocked(kid)
	p.mu.Unlock()

	p.missRefreshCount.Add(1)
	if !ok {
		return ssf.JWK{}, fmt.Errorf("jwks kid %q not found after refresh", kid)
	}
	return k, nil
}

func (p *Provider) findKeyLocked(kid string) (ssf.JWK, bool) {
	if kid == "" {
		if len(p.allKeys) == 1 {
			return p.allKeys[0], true
		}
		return ssf.JWK{}, false
	}
	k, ok := p.keys[kid]
	return k, ok
}

func (p *Provider) fetch(ctx context.Context) (ssf.JWKS, error) {
	if p.staticFile != "" {
		raw, err := os.ReadFile(p.staticFile)
		if err != nil {
			return ssf.JWKS{}, fmt.Errorf("read static jwks file: %w", err)
		}
		if len(raw) > maxJWKSBodyBytes {
			return ssf.JWKS{}, errors.New("static jwks file exceeds 1MB limit")
		}
		var ks ssf.JWKS
		if err := json.Unmarshal(raw, &ks); err != nil {
			return ssf.JWKS{}, fmt.Errorf("decode static jwks: %w", err)
		}
		return ks, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return ssf.JWKS{}, fmt.Errorf("build jwks request: %w", err)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return ssf.JWKS{}, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ssf.JWKS{}, fmt.Errorf("jwks endpoint returned HTTP %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, maxJWKSBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return ssf.JWKS{}, fmt.Errorf("read jwks response: %w", err)
	}
	if len(body) > maxJWKSBodyBytes {
		return ssf.JWKS{}, errors.New("jwks response exceeds 1MB limit")
	}
	var ks ssf.JWKS
	if err := json.Unmarshal(body, &ks); err != nil {
		return ssf.JWKS{}, fmt.Errorf("decode jwks response: %w", err)
	}
	return ks, nil
}

func (p *Provider) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_ssf_jwks_fetch_total Total JWKS key lookups by outcome\n")
	b.WriteString("# TYPE risk_ssf_jwks_fetch_total counter\n")
	fmt.Fprintf(&b, "risk_ssf_jwks_fetch_total{outcome=\"hit\"} %d\n", p.hitCount.Load())
	fmt.Fprintf(&b, "risk_ssf_jwks_fetch_total{outcome=\"miss_refresh\"} %d\n", p.missRefreshCount.Load())
	fmt.Fprintf(&b, "risk_ssf_jwks_fetch_total{outcome=\"cooldown_skip\"} %d\n", p.cooldownSkipCount.Load())
	fmt.Fprintf(&b, "risk_ssf_jwks_fetch_total{outcome=\"error\"} %d\n", p.errCount.Load())
	return b.String()
}
