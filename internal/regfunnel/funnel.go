package regfunnel

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ChannelEmail = "email"
	ChannelSMS   = "sms"

	defaultOTPTTL      = 5 * time.Minute
	defaultGraceTTL    = 60 * time.Second
	defaultStageTTL    = 10 * time.Minute
	defaultSessionTTL  = 15 * time.Minute
	defaultMaxAttempts = 5
	defaultPepper      = "dev-reg-otp-pepper"
)

var (
	ErrInvalidRequest        = errors.New("regfunnel: invalid request")
	ErrOTPNotFoundOrExpired  = errors.New("regfunnel: otp not found or expired")
	ErrOTPInvalid            = errors.New("regfunnel: otp invalid")
	ErrOTPBurned             = errors.New("regfunnel: otp burned after max attempts")
	ErrStageTokenInvalid     = errors.New("regfunnel: stage token invalid")
)

func NormalizeTenant(tenantID string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		return "default"
	}
	return t
}

func normalizeChannel(channel string) string {
	return strings.ToLower(strings.TrimSpace(channel))
}

func validChannel(ch string) bool {
	return ch == ChannelEmail || ch == ChannelSMS
}

// HashTarget computes a zero-plaintext HMAC-SHA256 hex digest of a normalized target (email or phone).
func HashTarget(pepper, tenantID, channel, target string) string {
	mac := hmac.New(sha256.New, []byte(pepper))
	normalized := strings.ToLower(strings.TrimSpace(target))
	_, _ = mac.Write([]byte(NormalizeTenant(tenantID) + "|" + normalizeChannel(channel) + "|" + normalized))
	return hex.EncodeToString(mac.Sum(nil))
}

// HashOTP computes a zero-plaintext HMAC-SHA256 hex digest of an OTP code scoped to tenant, channel, and targetHash.
func HashOTP(pepper, tenantID, channel, targetHash, code string) string {
	mac := hmac.New(sha256.New, []byte(pepper))
	_, _ = mac.Write([]byte(NormalizeTenant(tenantID) + "|" + normalizeChannel(channel) + "|" + strings.TrimSpace(targetHash) + "|" + strings.TrimSpace(code)))
	return hex.EncodeToString(mac.Sum(nil))
}

type OTPRecord struct {
	TenantID      string `json:"tenantId"`
	Channel       string `json:"channel"`
	TargetHash    string `json:"targetHash"`
	CurrHash      string `json:"currHash"`
	PrevHash      string `json:"prevHash,omitempty"`
	Attempts      int    `json:"attempts"`
	MaxAttempts   int    `json:"maxAttempts"`
	ExpiresAt     int64  `json:"expiresAt"`
	PrevExpiresAt int64  `json:"prevExpiresAt,omitempty"`
}

type StageToken struct {
	Token     string `json:"token"`
	TenantID  string `json:"tenantId"`
	EmailHash string `json:"emailHash"`
	IP24      string `json:"ip24,omitempty"`
	DeviceID  string `json:"deviceId,omitempty"`
	IssuedAt  int64  `json:"issuedAt"`
	ExpiresAt int64  `json:"expiresAt"`
}

type SendSession struct {
	Token         string `json:"token"`
	TenantID      string `json:"tenantId"`
	EmailHash     string `json:"emailHash"`
	IP24          string `json:"ip24,omitempty"`
	DeviceID      string `json:"deviceId,omitempty"`
	SendCount     int    `json:"sendCount"`
	CooldownUntil int64  `json:"cooldownUntil"`
	ExpiresAt     int64  `json:"expiresAt"`
}

type CaptchaAssessment struct {
	SessionToken    string `json:"sessionToken,omitempty"`
	CaptchaRequired bool   `json:"captchaRequired"`
	CooldownSec     int64  `json:"cooldownSec"`
	SendCount       int    `json:"sendCount"`
	EnvDrifted      bool   `json:"envDrifted"`
	EmailChanged    bool   `json:"emailChanged"`
}

type IssueResult struct {
	Channel          string             `json:"channel"`
	TargetHash       string             `json:"targetHash"`
	ExpiresAt        int64              `json:"expiresAt"`
	PrevExpiresAt    int64              `json:"prevExpiresAt,omitempty"`
	SendSessionToken string             `json:"sendSessionToken,omitempty"`
	Captcha          *CaptchaAssessment `json:"captcha,omitempty"`
}

type VerifyResult struct {
	Verified      bool   `json:"verified"`
	Channel       string `json:"channel"`
	RegStageToken string `json:"regStageToken,omitempty"`
	ExpiresAt     int64  `json:"expiresAt,omitempty"`
}

type Store interface {
	UpsertOTP(ctx context.Context, rec OTPRecord, graceTTLSec int64, nowSec int64) (OTPRecord, error)
	VerifyAndConsumeOTP(ctx context.Context, tenantID, channel, targetHash, codeHash string, nowSec int64) (matched bool, burned bool, attempts int, err error)
	PutStageToken(ctx context.Context, st StageToken) error
	GetStageToken(ctx context.Context, tenantID, token string, nowSec int64) (StageToken, bool, error)
	ConsumeStageToken(ctx context.Context, tenantID, token string, nowSec int64) (StageToken, bool, error)
	PutSendSession(ctx context.Context, ss SendSession) error
	GetSendSession(ctx context.Context, tenantID, token string, nowSec int64) (SendSession, bool, error)
}

type MemoryStore struct {
	mu       sync.RWMutex
	otps     map[string]OTPRecord
	stages   map[string]StageToken
	sessions map[string]SendSession
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		otps:     make(map[string]OTPRecord),
		stages:   make(map[string]StageToken),
		sessions: make(map[string]SendSession),
	}
}

func otpMemKey(tenantID, channel, targetHash string) string {
	return NormalizeTenant(tenantID) + "|" + normalizeChannel(channel) + "|" + strings.TrimSpace(targetHash)
}

func tokenMemKey(tenantID, token string) string {
	return NormalizeTenant(tenantID) + "|" + strings.TrimSpace(token)
}

func (s *MemoryStore) UpsertOTP(_ context.Context, rec OTPRecord, graceTTLSec int64, nowSec int64) (OTPRecord, error) {
	rec.TenantID = NormalizeTenant(rec.TenantID)
	rec.Channel = normalizeChannel(rec.Channel)
	rec.TargetHash = strings.TrimSpace(rec.TargetHash)
	rec.CurrHash = strings.TrimSpace(rec.CurrHash)
	if !validChannel(rec.Channel) || rec.TargetHash == "" || rec.CurrHash == "" {
		return OTPRecord{}, ErrInvalidRequest
	}
	if rec.MaxAttempts <= 0 {
		rec.MaxAttempts = defaultMaxAttempts
	}
	if graceTTLSec < 0 {
		graceTTLSec = 0
	}

	key := otpMemKey(rec.TenantID, rec.Channel, rec.TargetHash)
	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.otps[key]; ok && existing.ExpiresAt > nowSec && existing.CurrHash != "" {
		rec.PrevHash = existing.CurrHash
		prevExp := nowSec + graceTTLSec
		if existing.ExpiresAt < prevExp {
			prevExp = existing.ExpiresAt
		}
		if prevExp > nowSec {
			rec.PrevExpiresAt = prevExp
		} else {
			rec.PrevHash = ""
			rec.PrevExpiresAt = 0
		}
	} else {
		rec.PrevHash = ""
		rec.PrevExpiresAt = 0
	}
	rec.Attempts = 0
	s.otps[key] = rec
	return rec, nil
}

func (s *MemoryStore) VerifyAndConsumeOTP(_ context.Context, tenantID, channel, targetHash, codeHash string, nowSec int64) (bool, bool, int, error) {
	ch := normalizeChannel(channel)
	th := strings.TrimSpace(targetHash)
	chash := strings.TrimSpace(codeHash)
	if !validChannel(ch) || th == "" || chash == "" {
		return false, false, 0, ErrInvalidRequest
	}

	key := otpMemKey(tenantID, ch, th)
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.otps[key]
	if !ok {
		return false, false, 0, ErrOTPNotFoundOrExpired
	}
	currValid := rec.CurrHash != "" && rec.ExpiresAt > nowSec
	prevValid := rec.PrevHash != "" && rec.PrevExpiresAt > nowSec
	if !currValid && !prevValid {
		delete(s.otps, key)
		return false, false, 0, ErrOTPNotFoundOrExpired
	}

	matched := false
	if currValid && subtle.ConstantTimeCompare([]byte(rec.CurrHash), []byte(chash)) == 1 {
		matched = true
	} else if prevValid && subtle.ConstantTimeCompare([]byte(rec.PrevHash), []byte(chash)) == 1 {
		matched = true
	}
	if matched {
		delete(s.otps, key)
		return true, false, rec.Attempts, nil
	}

	rec.Attempts++
	maxAttempts := rec.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}
	if rec.Attempts >= maxAttempts {
		delete(s.otps, key)
		return false, true, rec.Attempts, nil
	}
	s.otps[key] = rec
	return false, false, rec.Attempts, nil
}

func (s *MemoryStore) PutStageToken(_ context.Context, st StageToken) error {
	st.TenantID = NormalizeTenant(st.TenantID)
	st.Token = strings.TrimSpace(st.Token)
	if st.Token == "" || st.EmailHash == "" {
		return ErrInvalidRequest
	}
	s.mu.Lock()
	s.stages[tokenMemKey(st.TenantID, st.Token)] = st
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) GetStageToken(_ context.Context, tenantID, token string, nowSec int64) (StageToken, bool, error) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return StageToken{}, false, nil
	}
	s.mu.RLock()
	st, ok := s.stages[tokenMemKey(tenantID, tok)]
	s.mu.RUnlock()
	if !ok || st.ExpiresAt <= nowSec {
		return StageToken{}, false, nil
	}
	return st, true, nil
}

func (s *MemoryStore) ConsumeStageToken(_ context.Context, tenantID, token string, nowSec int64) (StageToken, bool, error) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return StageToken{}, false, nil
	}
	key := tokenMemKey(tenantID, tok)
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.stages[key]
	if !ok {
		return StageToken{}, false, nil
	}
	delete(s.stages, key)
	if st.ExpiresAt <= nowSec {
		return StageToken{}, false, nil
	}
	return st, true, nil
}

func (s *MemoryStore) PutSendSession(_ context.Context, ss SendSession) error {
	ss.TenantID = NormalizeTenant(ss.TenantID)
	ss.Token = strings.TrimSpace(ss.Token)
	if ss.Token == "" || ss.EmailHash == "" {
		return ErrInvalidRequest
	}
	s.mu.Lock()
	s.sessions[tokenMemKey(ss.TenantID, ss.Token)] = ss
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) GetSendSession(_ context.Context, tenantID, token string, nowSec int64) (SendSession, bool, error) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return SendSession{}, false, nil
	}
	s.mu.RLock()
	ss, ok := s.sessions[tokenMemKey(tenantID, tok)]
	s.mu.RUnlock()
	if !ok || ss.ExpiresAt <= nowSec {
		return SendSession{}, false, nil
	}
	return ss, true, nil
}

type Config struct {
	Store       Store
	Pepper      string
	OTPTTL      time.Duration
	GraceTTL    time.Duration
	StageTTL    time.Duration
	SessionTTL  time.Duration
	MaxAttempts int
	NowFunc     func() time.Time
}

type Manager struct {
	store       Store
	pepper      string
	otpTTL      time.Duration
	graceTTL    time.Duration
	stageTTL    time.Duration
	sessionTTL  time.Duration
	maxAttempts int
	nowFunc     func() time.Time

	otpIssued       atomic.Int64
	otpVerified     atomic.Int64
	otpFailed       atomic.Int64
	otpBurned       atomic.Int64
	stageIssued     atomic.Int64
	stageValid      atomic.Int64
	stageRejected   atomic.Int64
	captchaExempt   atomic.Int64
	captchaRequired atomic.Int64
}

func NewManager(cfg Config) *Manager {
	st := cfg.Store
	if st == nil {
		st = NewMemoryStore()
	}
	pepper := cfg.Pepper
	if pepper == "" {
		pepper = defaultPepper
	}
	otpTTL := cfg.OTPTTL
	if otpTTL <= 0 {
		otpTTL = defaultOTPTTL
	}
	graceTTL := cfg.GraceTTL
	if graceTTL <= 0 {
		graceTTL = defaultGraceTTL
	}
	stageTTL := cfg.StageTTL
	if stageTTL <= 0 {
		stageTTL = defaultStageTTL
	}
	sessionTTL := cfg.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Manager{
		store:       st,
		pepper:      pepper,
		otpTTL:      otpTTL,
		graceTTL:    graceTTL,
		stageTTL:    stageTTL,
		sessionTTL:  sessionTTL,
		maxAttempts: maxAttempts,
		nowFunc:     nowFn,
	}
}

func generateToken(prefix string) (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}

func cooldownForSendCount(sendCount int) int64 {
	switch {
	case sendCount <= 1:
		return 30
	case sendCount == 2:
		return 60
	default:
		return 120
	}
}

func (m *Manager) EvaluateSendCaptcha(ctx context.Context, tenantID, sessionToken, email, ip24, deviceID string) (CaptchaAssessment, error) {
	tenant := NormalizeTenant(tenantID)
	tok := strings.TrimSpace(sessionToken)
	ip24 = strings.TrimSpace(ip24)
	deviceID = strings.TrimSpace(deviceID)
	nowSec := m.nowFunc().Unix()

	if tok == "" {
		m.captchaRequired.Add(1)
		return CaptchaAssessment{
			CaptchaRequired: true,
			SendCount:       0,
		}, nil
	}

	ss, ok, err := m.store.GetSendSession(ctx, tenant, tok, nowSec)
	if err != nil {
		return CaptchaAssessment{}, err
	}
	if !ok {
		m.captchaRequired.Add(1)
		return CaptchaAssessment{
			SessionToken:    tok,
			CaptchaRequired: true,
			SendCount:       0,
		}, nil
	}

	emailChanged := HashTarget(m.pepper, tenant, ChannelEmail, email) != ss.EmailHash
	envDrifted := (ss.IP24 != "" && ss.IP24 != ip24) || (ss.DeviceID != "" && ss.DeviceID != deviceID)
	exempt := ss.SendCount == 1 && !emailChanged && !envDrifted
	captchaRequired := !exempt

	var cooldownSec int64
	if ss.CooldownUntil > nowSec {
		cooldownSec = ss.CooldownUntil - nowSec
	}

	if captchaRequired {
		m.captchaRequired.Add(1)
	} else {
		m.captchaExempt.Add(1)
	}

	return CaptchaAssessment{
		SessionToken:    ss.Token,
		CaptchaRequired: captchaRequired,
		CooldownSec:     cooldownSec,
		SendCount:       ss.SendCount,
		EnvDrifted:      envDrifted,
		EmailChanged:    emailChanged,
	}, nil
}

func (m *Manager) IssueOTP(ctx context.Context, tenantID, channel, target, code, sessionToken, ip24, deviceID string) (IssueResult, error) {
	tenant := NormalizeTenant(tenantID)
	ch := normalizeChannel(channel)
	target = strings.TrimSpace(target)
	code = strings.TrimSpace(code)
	sessionToken = strings.TrimSpace(sessionToken)
	ip24 = strings.TrimSpace(ip24)
	deviceID = strings.TrimSpace(deviceID)

	if !validChannel(ch) || target == "" || code == "" {
		return IssueResult{}, ErrInvalidRequest
	}

	nowSec := m.nowFunc().Unix()
	targetHash := HashTarget(m.pepper, tenant, ch, target)
	codeHash := HashOTP(m.pepper, tenant, ch, targetHash, code)

	rec := OTPRecord{
		TenantID:    tenant,
		Channel:     ch,
		TargetHash:  targetHash,
		CurrHash:    codeHash,
		Attempts:    0,
		MaxAttempts: m.maxAttempts,
		ExpiresAt:   nowSec + int64(m.otpTTL.Seconds()),
	}
	saved, err := m.store.UpsertOTP(ctx, rec, int64(m.graceTTL.Seconds()), nowSec)
	if err != nil {
		return IssueResult{}, err
	}
	m.otpIssued.Add(1)

	res := IssueResult{
		Channel:       ch,
		TargetHash:    targetHash,
		ExpiresAt:     saved.ExpiresAt,
		PrevExpiresAt: saved.PrevExpiresAt,
	}

	if ch == ChannelEmail {
		var ss SendSession
		var found bool
		if sessionToken != "" {
			ss, found, err = m.store.GetSendSession(ctx, tenant, sessionToken, nowSec)
			if err != nil {
				return IssueResult{}, err
			}
		}

		emailChanged := false
		envDrifted := false
		if found {
			emailChanged = targetHash != ss.EmailHash
			envDrifted = (ss.IP24 != "" && ss.IP24 != ip24) || (ss.DeviceID != "" && ss.DeviceID != deviceID)
			ss.SendCount++
			if emailChanged {
				ss.EmailHash = targetHash
			}
		} else {
			tok, err := generateToken("rss_")
			if err != nil {
				return IssueResult{}, err
			}
			ss = SendSession{
				Token:     tok,
				TenantID:  tenant,
				EmailHash: targetHash,
				IP24:      ip24,
				DeviceID:  deviceID,
				SendCount: 1,
			}
		}

		cdSec := cooldownForSendCount(ss.SendCount)
		ss.CooldownUntil = nowSec + cdSec
		ss.ExpiresAt = nowSec + int64(m.sessionTTL.Seconds())
		if err := m.store.PutSendSession(ctx, ss); err != nil {
			return IssueResult{}, err
		}

		res.SendSessionToken = ss.Token
		res.Captcha = &CaptchaAssessment{
			SessionToken:    ss.Token,
			CaptchaRequired: !(ss.SendCount == 1 && !emailChanged && !envDrifted),
			CooldownSec:     cdSec,
			SendCount:       ss.SendCount,
			EnvDrifted:      envDrifted,
			EmailChanged:    emailChanged,
		}
	}

	return res, nil
}

func (m *Manager) VerifyOTP(ctx context.Context, tenantID, channel, target, code, ip24, deviceID string) (VerifyResult, error) {
	tenant := NormalizeTenant(tenantID)
	ch := normalizeChannel(channel)
	target = strings.TrimSpace(target)
	code = strings.TrimSpace(code)
	ip24 = strings.TrimSpace(ip24)
	deviceID = strings.TrimSpace(deviceID)

	if !validChannel(ch) || target == "" || code == "" {
		return VerifyResult{}, ErrInvalidRequest
	}

	nowSec := m.nowFunc().Unix()
	targetHash := HashTarget(m.pepper, tenant, ch, target)
	codeHash := HashOTP(m.pepper, tenant, ch, targetHash, code)

	matched, burned, _, err := m.store.VerifyAndConsumeOTP(ctx, tenant, ch, targetHash, codeHash, nowSec)
	if err != nil {
		if errors.Is(err, ErrOTPNotFoundOrExpired) {
			m.otpFailed.Add(1)
		}
		return VerifyResult{}, err
	}
	if burned {
		m.otpBurned.Add(1)
		return VerifyResult{}, ErrOTPBurned
	}
	if !matched {
		m.otpFailed.Add(1)
		return VerifyResult{}, ErrOTPInvalid
	}

	m.otpVerified.Add(1)
	res := VerifyResult{
		Verified: true,
		Channel:  ch,
	}

	if ch == ChannelEmail {
		tok, err := generateToken("rst_")
		if err != nil {
			return VerifyResult{}, err
		}
		exp := nowSec + int64(m.stageTTL.Seconds())
		st := StageToken{
			Token:     tok,
			TenantID:  tenant,
			EmailHash: targetHash,
			IP24:      ip24,
			DeviceID:  deviceID,
			IssuedAt:  nowSec,
			ExpiresAt: exp,
		}
		if err := m.store.PutStageToken(ctx, st); err != nil {
			return VerifyResult{}, err
		}
		m.stageIssued.Add(1)
		res.RegStageToken = tok
		res.ExpiresAt = exp
	}

	return res, nil
}

func (m *Manager) ValidateStageToken(ctx context.Context, tenantID, token, ip24, deviceID string, consume bool) (bool, error) {
	tenant := NormalizeTenant(tenantID)
	tok := strings.TrimSpace(token)
	ip24 = strings.TrimSpace(ip24)
	deviceID = strings.TrimSpace(deviceID)
	if tok == "" {
		m.stageRejected.Add(1)
		return false, nil
	}

	nowSec := m.nowFunc().Unix()
	var (
		st  StageToken
		ok  bool
		err error
	)
	if consume {
		st, ok, err = m.store.ConsumeStageToken(ctx, tenant, tok, nowSec)
	} else {
		st, ok, err = m.store.GetStageToken(ctx, tenant, tok, nowSec)
	}
	if err != nil {
		return false, err
	}
	if !ok {
		m.stageRejected.Add(1)
		return false, nil
	}

	if (st.IP24 != "" && st.IP24 != ip24) || (st.DeviceID != "" && st.DeviceID != deviceID) {
		m.stageRejected.Add(1)
		return false, nil
	}

	m.stageValid.Add(1)
	return true, nil
}

func (m *Manager) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_regfunnel_ops_total Registration funnel OTP, stage token, and captcha exemption operations\n")
	b.WriteString("# TYPE risk_regfunnel_ops_total counter\n")
	fmt.Fprintf(&b, "risk_regfunnel_ops_total{op=\"otp_issued\"} %d\n", m.otpIssued.Load())
	fmt.Fprintf(&b, "risk_regfunnel_ops_total{op=\"otp_verified\"} %d\n", m.otpVerified.Load())
	fmt.Fprintf(&b, "risk_regfunnel_ops_total{op=\"otp_failed\"} %d\n", m.otpFailed.Load())
	fmt.Fprintf(&b, "risk_regfunnel_ops_total{op=\"otp_burned\"} %d\n", m.otpBurned.Load())
	fmt.Fprintf(&b, "risk_regfunnel_ops_total{op=\"stage_issued\"} %d\n", m.stageIssued.Load())
	fmt.Fprintf(&b, "risk_regfunnel_ops_total{op=\"stage_valid\"} %d\n", m.stageValid.Load())
	fmt.Fprintf(&b, "risk_regfunnel_ops_total{op=\"stage_rejected\"} %d\n", m.stageRejected.Load())
	fmt.Fprintf(&b, "risk_regfunnel_ops_total{op=\"captcha_exempt\"} %d\n", m.captchaExempt.Load())
	fmt.Fprintf(&b, "risk_regfunnel_ops_total{op=\"captcha_required\"} %d\n", m.captchaRequired.Load())
	return b.String()
}
