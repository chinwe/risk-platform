package ssf

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	EventSessionRevoked            = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	EventCredentialChange          = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
	EventTokenClaimsChange         = "https://schemas.openid.net/secevent/caep/event-type/token-claims-change"
	EventAssuranceLevelChange      = "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change"
	EventDeviceComplianceChange    = "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change"
	EventAccountCompromised        = "https://schemas.openid.net/secevent/risc/event-type/account-compromised"
	EventAccountCredChangeRequired = "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required"

	ErrInvalidRequest       = "invalid_request"
	ErrAuthenticationFailed = "authentication_failed"
	ErrInvalidIssuer        = "invalid_issuer"
	ErrInvalidAudience      = "invalid_audience"
)

type Audience []string

func (a *Audience) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "null" || trimmed == "" {
		*a = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = Audience{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*a = Audience(multi)
		return nil
	}
	return errors.New("aud must be a string or array of strings")
}

type SubjectID struct {
	Format    string `json:"format,omitempty"`
	Email     string `json:"email,omitempty"`
	ID        string `json:"id,omitempty"`
	Iss       string `json:"iss,omitempty"`
	Sub       string `json:"sub,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	TenantID  string `json:"tenant_id,omitempty"`
	URI       string `json:"uri,omitempty"`
}

func (s SubjectID) CanonicalSubjectID() string {
	for _, candidate := range []string{s.ID, s.Sub, s.Email, s.URI} {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

type SETClaims struct {
	Iss    string                    `json:"iss"`
	Iat    int64                     `json:"iat"`
	Jti    string                    `json:"jti"`
	Aud    Audience                  `json:"aud,omitempty"`
	SubID  *SubjectID                `json:"sub_id,omitempty"`
	Events map[string]map[string]any `json:"events"`
}

type ActionType string

const (
	ActionForceLogout  ActionType = "force_logout"
	ActionRevokeTicket ActionType = "revoke_ticket"
	ActionRequireMFA   ActionType = "require_mfa"
)

type RevocationAction struct {
	Action     ActionType
	EventType  string
	JTI        string
	Issuer     string
	Subject    SubjectID
	Reason     string
	ReceivedAt int64
}

type DeliveryError struct {
	Err         string `json:"err"`
	Description string `json:"description"`
}

func (e *DeliveryError) Error() string {
	return e.Err + ": " + e.Description
}

type TokenVerifier interface {
	Verify(rawToken string) (SETClaims, *DeliveryError)
}

type HS256Verifier struct {
	Secret []byte
}

type jwsHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
}

func SignHS256(claims SETClaims, secret []byte) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("empty HMAC secret")
	}
	hdrBytes, err := json.Marshal(jwsHeader{Alg: "HS256", Typ: "secevent+jwt"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

func (v HS256Verifier) Verify(rawToken string) (SETClaims, *DeliveryError) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return SETClaims{}, &DeliveryError{
			Err:         ErrInvalidRequest,
			Description: "malformed SET JWS compact serialization",
		}
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return SETClaims{}, &DeliveryError{
			Err:         ErrInvalidRequest,
			Description: "invalid JWS header encoding",
		}
	}
	var hdr jwsHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return SETClaims{}, &DeliveryError{
			Err:         ErrInvalidRequest,
			Description: "invalid JWS header JSON",
		}
	}
	if hdr.Alg != "HS256" || len(v.Secret) == 0 {
		return SETClaims{}, &DeliveryError{
			Err:         ErrAuthenticationFailed,
			Description: "unsupported or unverified JWS algorithm",
		}
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return SETClaims{}, &DeliveryError{
			Err:         ErrAuthenticationFailed,
			Description: "invalid JWS signature encoding",
		}
	}
	mac := hmac.New(sha256.New, v.Secret)
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return SETClaims{}, &DeliveryError{
			Err:         ErrAuthenticationFailed,
			Description: "SET signature verification failed",
		}
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return SETClaims{}, &DeliveryError{
			Err:         ErrInvalidRequest,
			Description: "invalid JWS payload encoding",
		}
	}
	var claims SETClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return SETClaims{}, &DeliveryError{
			Err:         ErrInvalidRequest,
			Description: "invalid SET claims JSON",
		}
	}
	return claims, nil
}

type ActionSink interface {
	Emit(ctx context.Context, action RevocationAction) error
}

type ReplayStore interface {
	ClaimJTI(ctx context.Context, jti string, ttl time.Duration) (claimed bool, err error)
}

type MemoryActionSink struct {
	mu      sync.Mutex
	actions []RevocationAction
}

func NewMemoryActionSink() *MemoryActionSink {
	return &MemoryActionSink{}
}

func (s *MemoryActionSink) Emit(_ context.Context, action RevocationAction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actions = append(s.actions, action)
	return nil
}

func (s *MemoryActionSink) Actions() []RevocationAction {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RevocationAction, len(s.actions))
	copy(out, s.actions)
	return out
}

type Config struct {
	AllowedIssuers   []string
	ExpectedAudience string
	MaxSkewSec       int64
	JTITTLSec        int64
	Verifier         TokenVerifier
	Sink             ActionSink
	ReplayStore      ReplayStore
}

type IngestResult struct {
	JTI       string
	Duplicate bool
	Actions   []RevocationAction
}

type metricKey struct {
	eventType string
	outcome   string
}

type Receiver struct {
	allowedIssuers   map[string]struct{}
	expectedAudience string
	maxSkewSec       int64
	jtiTTLSec        int64
	verifier         TokenVerifier
	sink             ActionSink
	replayStore      ReplayStore

	mu       sync.Mutex
	seenJTI  map[string]int64
	counters map[metricKey]int64
}

func NewReceiver(cfg Config) *Receiver {
	maxSkew := cfg.MaxSkewSec
	if maxSkew <= 0 {
		maxSkew = 300
	}
	jtiTTL := cfg.JTITTLSec
	if jtiTTL <= 0 {
		jtiTTL = 3600
	}
	issuers := make(map[string]struct{}, len(cfg.AllowedIssuers))
	for _, iss := range cfg.AllowedIssuers {
		if trimmed := strings.TrimSpace(iss); trimmed != "" {
			issuers[trimmed] = struct{}{}
		}
	}
	return &Receiver{
		allowedIssuers:   issuers,
		expectedAudience: strings.TrimSpace(cfg.ExpectedAudience),
		maxSkewSec:       maxSkew,
		jtiTTLSec:        jtiTTL,
		verifier:         cfg.Verifier,
		sink:             cfg.Sink,
		replayStore:      cfg.ReplayStore,
		seenJTI:          make(map[string]int64),
		counters:         make(map[metricKey]int64),
	}
}

func (r *Receiver) SetReplayStore(store ReplayStore) {
	if r == nil {
		return
	}
	r.replayStore = store
}

func (r *Receiver) Ingest(ctx context.Context, rawSET string, nowSec int64) (IngestResult, *DeliveryError) {
	if nowSec <= 0 {
		nowSec = time.Now().Unix()
	}
	if r.verifier == nil {
		r.incMetric("unknown", "rejected")
		return IngestResult{}, &DeliveryError{
			Err:         ErrAuthenticationFailed,
			Description: "token verifier not configured",
		}
	}

	claims, derr := r.verifier.Verify(rawSET)
	if derr != nil {
		r.incMetric("unknown", "rejected")
		return IngestResult{}, derr
	}

	if strings.TrimSpace(claims.Jti) == "" || strings.TrimSpace(claims.Iss) == "" || len(claims.Events) == 0 {
		r.incMetric(firstEventLabel(claims.Events), "rejected")
		return IngestResult{}, &DeliveryError{
			Err:         ErrInvalidRequest,
			Description: "SET requires non-empty jti, iss, and events",
		}
	}

	if len(r.allowedIssuers) > 0 {
		if _, ok := r.allowedIssuers[claims.Iss]; !ok {
			r.incMetric(firstEventLabel(claims.Events), "rejected")
			return IngestResult{}, &DeliveryError{
				Err:         ErrInvalidIssuer,
				Description: "issuer is not allowed",
			}
		}
	}

	if r.expectedAudience != "" && !containsAudience(claims.Aud, r.expectedAudience) {
		r.incMetric(firstEventLabel(claims.Events), "rejected")
		return IngestResult{}, &DeliveryError{
			Err:         ErrInvalidAudience,
			Description: "audience does not match expected receiver",
		}
	}

	if claims.Iat > 0 {
		skew := nowSec - claims.Iat
		if skew < 0 {
			skew = -skew
		}
		if skew > r.maxSkewSec {
			r.incMetric(firstEventLabel(claims.Events), "rejected")
			return IngestResult{}, &DeliveryError{
				Err:         ErrInvalidRequest,
				Description: "SET iat exceeds allowed clock skew",
			}
		}
	}

	r.mu.Lock()
	r.pruneExpiredLocked(nowSec)
	if seenAt, exists := r.seenJTI[claims.Jti]; exists && nowSec-seenAt < r.jtiTTLSec {
		r.counters[metricKey{eventType: firstEventLabel(claims.Events), outcome: "duplicate"}]++
		r.mu.Unlock()
		return IngestResult{JTI: claims.Jti, Duplicate: true}, nil
	}
	r.mu.Unlock()

	actions, routedEvents := routeEvents(claims, nowSec)
	if len(routedEvents) == 0 {
		r.incMetric(firstEventLabel(claims.Events), "rejected")
		return IngestResult{}, &DeliveryError{
			Err:         ErrInvalidRequest,
			Description: "no supported SSF event types in SET",
		}
	}

	if r.replayStore != nil {
		claimed, err := r.replayStore.ClaimJTI(ctx, claims.Jti, time.Duration(r.jtiTTLSec)*time.Second)
		if err == nil && !claimed {
			r.incMetric(firstEventLabel(claims.Events), "duplicate")
			return IngestResult{JTI: claims.Jti, Duplicate: true}, nil
		}
	}

	if r.sink != nil {
		for _, act := range actions {
			if err := r.sink.Emit(ctx, act); err != nil {
				r.incMetric(shortEventName(act.EventType), "rejected")
				return IngestResult{}, &DeliveryError{
					Err:         ErrInvalidRequest,
					Description: "action sink rejected event",
				}
			}
		}
	}

	r.mu.Lock()
	r.seenJTI[claims.Jti] = nowSec
	for _, ev := range routedEvents {
		r.counters[metricKey{eventType: shortEventName(ev), outcome: "accepted"}]++
	}
	r.mu.Unlock()

	return IngestResult{
		JTI:       claims.Jti,
		Duplicate: false,
		Actions:   actions,
	}, nil
}

func (r *Receiver) PrometheusMetrics() string {
	r.mu.Lock()
	keys := make([]metricKey, 0, len(r.counters))
	snapshot := make(map[metricKey]int64, len(r.counters))
	for k, v := range r.counters {
		keys = append(keys, k)
		snapshot[k] = v
	}
	r.mu.Unlock()

	sort.Slice(keys, func(i, j int) bool {
		if keys[i].eventType != keys[j].eventType {
			return keys[i].eventType < keys[j].eventType
		}
		return keys[i].outcome < keys[j].outcome
	})

	var b strings.Builder
	b.WriteString("# HELP risk_ssf_signals_total Total SSF/CAEP signals processed by event_type and outcome\n")
	b.WriteString("# TYPE risk_ssf_signals_total counter\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "risk_ssf_signals_total{event_type=%q,outcome=%q} %d\n", k.eventType, k.outcome, snapshot[k])
	}
	return b.String()
}

func (r *Receiver) incMetric(eventType, outcome string) {
	r.mu.Lock()
	r.counters[metricKey{eventType: eventType, outcome: outcome}]++
	r.mu.Unlock()
}

func (r *Receiver) pruneExpiredLocked(nowSec int64) {
	for jti, seenAt := range r.seenJTI {
		if nowSec-seenAt >= r.jtiTTLSec {
			delete(r.seenJTI, jti)
		}
	}
}

func containsAudience(aud Audience, expected string) bool {
	for _, a := range aud {
		if a == expected {
			return true
		}
	}
	return false
}

func routeEvents(claims SETClaims, nowSec int64) ([]RevocationAction, []string) {
	eventTypes := make([]string, 0, len(claims.Events))
	for ev := range claims.Events {
		eventTypes = append(eventTypes, ev)
	}
	sort.Strings(eventTypes)

	var actions []RevocationAction
	var routed []string
	for _, ev := range eventTypes {
		payload := claims.Events[ev]
		var mapped []ActionType
		switch ev {
		case EventSessionRevoked, EventCredentialChange, EventAccountCompromised:
			mapped = []ActionType{ActionForceLogout, ActionRevokeTicket}
		case EventAccountCredChangeRequired:
			mapped = []ActionType{ActionForceLogout, ActionRequireMFA}
		case EventTokenClaimsChange:
			mapped = []ActionType{ActionRevokeTicket}
		case EventAssuranceLevelChange:
			mapped = []ActionType{ActionRequireMFA}
		case EventDeviceComplianceChange:
			if status, _ := payload["current_status"].(string); status == "not-compliant" {
				mapped = []ActionType{ActionForceLogout}
			} else {
				mapped = []ActionType{ActionRequireMFA}
			}
		default:
			continue
		}

		subj := resolveSubject(claims.SubID, payload)
		reason := extractReason(payload)
		routed = append(routed, ev)
		for _, act := range mapped {
			actions = append(actions, RevocationAction{
				Action:     act,
				EventType:  ev,
				JTI:        claims.Jti,
				Issuer:     claims.Iss,
				Subject:    subj,
				Reason:     reason,
				ReceivedAt: nowSec,
			})
		}
	}
	return actions, routed
}

func resolveSubject(top *SubjectID, payload map[string]any) SubjectID {
	if top != nil {
		return *top
	}
	raw, ok := payload["subject"].(map[string]any)
	if !ok {
		return SubjectID{}
	}
	str := func(k string) string {
		v, _ := raw[k].(string)
		return v
	}
	return SubjectID{
		Format:    str("format"),
		Email:     str("email"),
		ID:        str("id"),
		Iss:       str("iss"),
		Sub:       str("sub"),
		SessionID: str("session_id"),
		TenantID:  str("tenant_id"),
		URI:       str("uri"),
	}
}

func extractReason(payload map[string]any) string {
	for _, k := range []string{"reason", "reason_admin", "reason_user", "current_status"} {
		if v, ok := payload[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func firstEventLabel(events map[string]map[string]any) string {
	if len(events) == 0 {
		return "unknown"
	}
	keys := make([]string, 0, len(events))
	for k := range events {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return shortEventName(keys[0])
}

func shortEventName(uri string) string {
	if uri == "" {
		return "unknown"
	}
	if idx := strings.LastIndex(uri, "/"); idx >= 0 && idx+1 < len(uri) {
		return uri[idx+1:]
	}
	return uri
}
