package dbsc

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultSessionTTL   = 24 * time.Hour
	defaultChallengeTTL = 120 * time.Second
	defaultClockSkew    = 300 * time.Second
	minRSAModulusBits   = 2048
)

var (
	ErrInvalidRequest           = errors.New("dbsc: invalid request")
	ErrInvalidProof             = errors.New("dbsc: invalid proof")
	ErrChallengeReplayOrExpired = errors.New("dbsc: challenge replay or expired")
	ErrSessionNotBound          = errors.New("dbsc: session not bound")
)

type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	Crv string `json:"crv,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

func Thumbprint(jwk JWK) (string, error) {
	var canonical []byte
	var err error
	switch jwk.Kty {
	case "EC":
		if _, err := parseECDSAP256PublicKey(jwk); err != nil {
			return "", err
		}
		type ecThumb struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}
		canonical, err = json.Marshal(ecThumb{
			Crv: jwk.Crv,
			Kty: "EC",
			X:   jwk.X,
			Y:   jwk.Y,
		})
	case "RSA":
		if _, err := parseRSAPublicKey(jwk); err != nil {
			return "", err
		}
		type rsaThumb struct {
			E   string `json:"e"`
			Kty string `json:"kty"`
			N   string `json:"n"`
		}
		canonical, err = json.Marshal(rsaThumb{
			E:   jwk.E,
			Kty: "RSA",
			N:   jwk.N,
		})
	default:
		return "", fmt.Errorf("dbsc: unsupported JWK kty %q", jwk.Kty)
	}
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

type Challenge struct {
	Nonce     string `json:"nonce"`
	TenantID  string `json:"tenantId"`
	SessionID string `json:"sessionId"`
	SubjectID string `json:"subjectId,omitempty"`
	ExpiresAt int64  `json:"expiresAt"`
}

type BoundSession struct {
	TenantID  string `json:"tenantId"`
	SessionID string `json:"sessionId"`
	SubjectID string `json:"subjectId,omitempty"`
	JKT       string `json:"jkt"`
	PublicKey JWK    `json:"publicKey"`
	BoundAt   int64  `json:"boundAt"`
	ExpiresAt int64  `json:"expiresAt"`
}

type Store interface {
	PutChallenge(ctx context.Context, ch Challenge) error
	ConsumeChallenge(ctx context.Context, tenantID, sessionID, nonce string, nowSec int64) (Challenge, bool, error)
	BindSession(ctx context.Context, sess BoundSession) error
	GetSession(ctx context.Context, tenantID, sessionID string, nowSec int64) (BoundSession, bool, error)
	RevokeSession(ctx context.Context, tenantID, sessionID string) error
}

type MemoryStore struct {
	mu         sync.RWMutex
	challenges map[string]Challenge
	sessions   map[string]BoundSession
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		challenges: make(map[string]Challenge),
		sessions:   make(map[string]BoundSession),
	}
}

func normalizeTenant(tenantID string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		return "default"
	}
	return t
}

func challengeMapKey(tenantID, sessionID, nonce string) string {
	return normalizeTenant(tenantID) + "|" + strings.TrimSpace(sessionID) + "|" + strings.TrimSpace(nonce)
}

func sessionMapKey(tenantID, sessionID string) string {
	return normalizeTenant(tenantID) + "|" + strings.TrimSpace(sessionID)
}

func (s *MemoryStore) PutChallenge(_ context.Context, ch Challenge) error {
	if strings.TrimSpace(ch.SessionID) == "" || strings.TrimSpace(ch.Nonce) == "" {
		return ErrInvalidRequest
	}
	ch.TenantID = normalizeTenant(ch.TenantID)
	s.mu.Lock()
	s.challenges[challengeMapKey(ch.TenantID, ch.SessionID, ch.Nonce)] = ch
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) ConsumeChallenge(_ context.Context, tenantID, sessionID, nonce string, nowSec int64) (Challenge, bool, error) {
	key := challengeMapKey(tenantID, sessionID, nonce)
	s.mu.Lock()
	ch, ok := s.challenges[key]
	if ok {
		delete(s.challenges, key)
	}
	s.mu.Unlock()
	if !ok || ch.ExpiresAt <= nowSec {
		return Challenge{}, false, nil
	}
	return ch, true, nil
}

func (s *MemoryStore) BindSession(_ context.Context, sess BoundSession) error {
	if strings.TrimSpace(sess.SessionID) == "" {
		return ErrInvalidRequest
	}
	sess.TenantID = normalizeTenant(sess.TenantID)
	s.mu.Lock()
	s.sessions[sessionMapKey(sess.TenantID, sess.SessionID)] = sess
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) GetSession(_ context.Context, tenantID, sessionID string, nowSec int64) (BoundSession, bool, error) {
	key := sessionMapKey(tenantID, sessionID)
	s.mu.RLock()
	sess, ok := s.sessions[key]
	s.mu.RUnlock()
	if !ok || sess.ExpiresAt <= nowSec {
		return BoundSession{}, false, nil
	}
	return sess, true, nil
}

func (s *MemoryStore) RevokeSession(_ context.Context, tenantID, sessionID string) error {
	key := sessionMapKey(tenantID, sessionID)
	s.mu.Lock()
	delete(s.sessions, key)
	s.mu.Unlock()
	return nil
}

type CacheInvalidator interface {
	Invalidate(tenantID, subjectID, eventType string)
}

type Config struct {
	Store        Store
	Invalidator  CacheInvalidator
	SessionTTL   time.Duration
	ChallengeTTL time.Duration
	ClockSkew    time.Duration
	NowFunc      func() time.Time
}

type Verifier struct {
	store        Store
	invalidator  CacheInvalidator
	sessionTTL   time.Duration
	challengeTTL time.Duration
	clockSkew    time.Duration
	nowFunc      func() time.Time

	opChallenge     atomic.Int64
	opRegister      atomic.Int64
	opVerify        atomic.Int64
	opRevoke        atomic.Int64
	opReplayBlocked atomic.Int64
	opInvalid       atomic.Int64
}

func NewVerifier(cfg Config) *Verifier {
	store := cfg.Store
	if store == nil {
		store = NewMemoryStore()
	}
	sessionTTL := cfg.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	challengeTTL := cfg.ChallengeTTL
	if challengeTTL <= 0 {
		challengeTTL = defaultChallengeTTL
	}
	clockSkew := cfg.ClockSkew
	if clockSkew <= 0 {
		clockSkew = defaultClockSkew
	}
	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Verifier{
		store:        store,
		invalidator:  cfg.Invalidator,
		sessionTTL:   sessionTTL,
		challengeTTL: challengeTTL,
		clockSkew:    clockSkew,
		nowFunc:      nowFunc,
	}
}

type jwsHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
	JWK *JWK   `json:"jwk,omitempty"`
}

type proofClaims struct {
	JTI string `json:"jti"`
	Aud string `json:"aud,omitempty"`
	IAT int64  `json:"iat"`
	Sub string `json:"sub,omitempty"`
}

func (v *Verifier) IssueChallenge(ctx context.Context, tenantID, sessionID, subjectID string) (Challenge, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		v.opInvalid.Add(1)
		return Challenge{}, fmt.Errorf("%w: sessionId is required", ErrInvalidRequest)
	}
	rawNonce := make([]byte, 32)
	if _, err := rand.Read(rawNonce); err != nil {
		return Challenge{}, err
	}
	nowSec := v.nowFunc().Unix()
	ttlSec := int64(v.challengeTTL.Seconds())
	if ttlSec <= 0 {
		ttlSec = 120
	}
	ch := Challenge{
		Nonce:     base64.RawURLEncoding.EncodeToString(rawNonce),
		TenantID:  normalizeTenant(tenantID),
		SessionID: sid,
		SubjectID: strings.TrimSpace(subjectID),
		ExpiresAt: nowSec + ttlSec,
	}
	if err := v.store.PutChallenge(ctx, ch); err != nil {
		return Challenge{}, err
	}
	v.opChallenge.Add(1)
	return ch, nil
}

func (v *Verifier) RegisterSession(ctx context.Context, tenantID, sessionID, subjectID, proofJWT, expectedAud string) (BoundSession, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" || strings.TrimSpace(proofJWT) == "" {
		v.opInvalid.Add(1)
		return BoundSession{}, fmt.Errorf("%w: sessionId and proof are required", ErrInvalidRequest)
	}
	nowSec := v.nowFunc().Unix()
	hdr, claims, signingInput, sig, err := v.parseAndValidateProof(proofJWT, expectedAud, nowSec)
	if err != nil {
		v.opInvalid.Add(1)
		return BoundSession{}, err
	}
	if hdr.JWK == nil {
		v.opInvalid.Add(1)
		return BoundSession{}, fmt.Errorf("%w: embedded jwk header is required", ErrInvalidProof)
	}
	if err := verifySignature(hdr.Alg, *hdr.JWK, signingInput, sig); err != nil {
		v.opInvalid.Add(1)
		return BoundSession{}, fmt.Errorf("%w: %v", ErrInvalidProof, err)
	}

	ch, ok, err := v.store.ConsumeChallenge(ctx, tenantID, sid, claims.JTI, nowSec)
	if err != nil {
		return BoundSession{}, err
	}
	if !ok {
		v.opReplayBlocked.Add(1)
		return BoundSession{}, ErrChallengeReplayOrExpired
	}

	jkt, err := Thumbprint(*hdr.JWK)
	if err != nil {
		v.opInvalid.Add(1)
		return BoundSession{}, fmt.Errorf("%w: %v", ErrInvalidProof, err)
	}
	subj := strings.TrimSpace(subjectID)
	if subj == "" {
		subj = ch.SubjectID
	}
	ttlSec := int64(v.sessionTTL.Seconds())
	if ttlSec <= 0 {
		ttlSec = int64(defaultSessionTTL.Seconds())
	}
	sess := BoundSession{
		TenantID:  normalizeTenant(tenantID),
		SessionID: sid,
		SubjectID: subj,
		JKT:       jkt,
		PublicKey: *hdr.JWK,
		BoundAt:   nowSec,
		ExpiresAt: nowSec + ttlSec,
	}
	if err := v.store.BindSession(ctx, sess); err != nil {
		return BoundSession{}, err
	}
	v.invalidateSubject(sess.TenantID, sess.SubjectID)
	v.opRegister.Add(1)
	return sess, nil
}

func (v *Verifier) VerifyProof(ctx context.Context, tenantID, sessionID, proofJWT, expectedAud string) (BoundSession, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" || strings.TrimSpace(proofJWT) == "" {
		v.opInvalid.Add(1)
		return BoundSession{}, fmt.Errorf("%w: sessionId and proof are required", ErrInvalidRequest)
	}
	nowSec := v.nowFunc().Unix()
	sess, ok, err := v.store.GetSession(ctx, tenantID, sid, nowSec)
	if err != nil {
		return BoundSession{}, err
	}
	if !ok {
		v.opInvalid.Add(1)
		return BoundSession{}, ErrSessionNotBound
	}

	hdr, claims, signingInput, sig, err := v.parseAndValidateProof(proofJWT, expectedAud, nowSec)
	if err != nil {
		v.opInvalid.Add(1)
		return BoundSession{}, err
	}
	if err := verifySignature(hdr.Alg, sess.PublicKey, signingInput, sig); err != nil {
		v.opInvalid.Add(1)
		return BoundSession{}, fmt.Errorf("%w: %v", ErrInvalidProof, err)
	}

	_, consumed, err := v.store.ConsumeChallenge(ctx, tenantID, sid, claims.JTI, nowSec)
	if err != nil {
		return BoundSession{}, err
	}
	if !consumed {
		v.opReplayBlocked.Add(1)
		return BoundSession{}, ErrChallengeReplayOrExpired
	}

	v.opVerify.Add(1)
	return sess, nil
}

func (v *Verifier) RevokeSession(ctx context.Context, tenantID, sessionID, subjectID string) error {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		v.opInvalid.Add(1)
		return fmt.Errorf("%w: sessionId is required", ErrInvalidRequest)
	}
	if err := v.store.RevokeSession(ctx, tenantID, sid); err != nil {
		return err
	}
	v.invalidateSubject(normalizeTenant(tenantID), strings.TrimSpace(subjectID))
	v.opRevoke.Add(1)
	return nil
}

func (v *Verifier) invalidateSubject(tenantID, subjectID string) {
	if v.invalidator == nil || subjectID == "" {
		return
	}
	v.invalidator.Invalidate(tenantID, subjectID, "session.refresh")
	v.invalidator.Invalidate(tenantID, subjectID, "auth.login")
}

func (v *Verifier) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_dbsc_ops_total Total DBSC operations by type\n")
	b.WriteString("# TYPE risk_dbsc_ops_total counter\n")
	fmt.Fprintf(&b, "risk_dbsc_ops_total{op=\"challenge\"} %d\n", v.opChallenge.Load())
	fmt.Fprintf(&b, "risk_dbsc_ops_total{op=\"register\"} %d\n", v.opRegister.Load())
	fmt.Fprintf(&b, "risk_dbsc_ops_total{op=\"verify\"} %d\n", v.opVerify.Load())
	fmt.Fprintf(&b, "risk_dbsc_ops_total{op=\"revoke\"} %d\n", v.opRevoke.Load())
	fmt.Fprintf(&b, "risk_dbsc_ops_total{op=\"replay_blocked\"} %d\n", v.opReplayBlocked.Load())
	fmt.Fprintf(&b, "risk_dbsc_ops_total{op=\"invalid\"} %d\n", v.opInvalid.Load())
	return b.String()
}

func (v *Verifier) parseAndValidateProof(rawJWT, expectedAud string, nowSec int64) (jwsHeader, proofClaims, string, []byte, error) {
	parts := strings.Split(strings.TrimSpace(rawJWT), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: malformed JWS compact serialization", ErrInvalidProof)
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: invalid JWS header encoding", ErrInvalidProof)
	}
	var hdr jwsHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: invalid JWS header JSON", ErrInvalidProof)
	}
	if hdr.Alg != "ES256" && hdr.Alg != "RS256" {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: unsupported alg %q", ErrInvalidProof, hdr.Alg)
	}
	if hdr.Typ != "" && !strings.EqualFold(hdr.Typ, "dbsc+jwt") && !strings.EqualFold(hdr.Typ, "JWT") {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: unsupported typ %q", ErrInvalidProof, hdr.Typ)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: invalid JWS payload encoding", ErrInvalidProof)
	}
	var claims proofClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: invalid JWS claims JSON", ErrInvalidProof)
	}
	if strings.TrimSpace(claims.JTI) == "" {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: jti claim is required", ErrInvalidProof)
	}
	if expectedAud != "" && claims.Aud != expectedAud {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: audience mismatch", ErrInvalidProof)
	}
	skewSec := int64(v.clockSkew.Seconds())
	if claims.IAT <= 0 || claims.IAT < nowSec-skewSec || claims.IAT > nowSec+skewSec {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: iat outside allowed clock skew", ErrInvalidProof)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return jwsHeader{}, proofClaims{}, "", nil, fmt.Errorf("%w: invalid JWS signature encoding", ErrInvalidProof)
	}
	return hdr, claims, parts[0] + "." + parts[1], sig, nil
}

func verifySignature(alg string, jwk JWK, signingInput string, sig []byte) error {
	if jwk.Use != "" && jwk.Use != "sig" {
		return errors.New("jwk use is not sig")
	}
	if jwk.Alg != "" && jwk.Alg != alg {
		return errors.New("jwk alg mismatch")
	}
	digest := sha256.Sum256([]byte(signingInput))
	switch alg {
	case "ES256":
		pub, err := parseECDSAP256PublicKey(jwk)
		if err != nil {
			return err
		}
		if len(sig) != 64 {
			return errors.New("invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return errors.New("ES256 signature verification failed")
		}
		return nil
	case "RS256":
		pub, err := parseRSAPublicKey(jwk)
		if err != nil {
			return err
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("RS256 signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported algorithm %q", alg)
	}
}

func parseRSAPublicKey(jwk JWK) (*rsa.PublicKey, error) {
	if jwk.Kty != "RSA" || jwk.N == "" || jwk.E == "" {
		return nil, errors.New("invalid RSA JWK fields")
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid RSA JWK modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, errors.New("invalid RSA JWK exponent")
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.BitLen() < minRSAModulusBits {
		return nil, fmt.Errorf("RSA modulus too small: %d bits", n.BitLen())
	}
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() {
		return nil, errors.New("RSA exponent out of range")
	}
	eVal := eBig.Int64()
	if eVal < 3 || eVal > 1<<31-1 {
		return nil, errors.New("RSA exponent out of bounds")
	}
	return &rsa.PublicKey{N: n, E: int(eVal)}, nil
}

func parseECDSAP256PublicKey(jwk JWK) (*ecdsa.PublicKey, error) {
	if jwk.Kty != "EC" || jwk.Crv != "P-256" || jwk.X == "" || jwk.Y == "" {
		return nil, errors.New("invalid EC P-256 JWK fields")
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(xBytes) != 32 {
		return nil, errors.New("invalid EC P-256 x coordinate")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(yBytes) != 32 {
		return nil, errors.New("invalid EC P-256 y coordinate")
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xBytes)
	copy(uncompressed[33:65], yBytes)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return nil, errors.New("EC public key point not on P-256 curve")
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}

func JWKFromPublicKey(kid string, pub any) (JWK, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() || k.X == nil || k.Y == nil {
			return JWK{}, errors.New("EC JWK requires a P-256 public key")
		}
		xBytes := make([]byte, 32)
		yBytes := make([]byte, 32)
		k.X.FillBytes(xBytes)
		k.Y.FillBytes(yBytes)
		return JWK{
			Kty: "EC",
			Kid: kid,
			Alg: "ES256",
			Use: "sig",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(xBytes),
			Y:   base64.RawURLEncoding.EncodeToString(yBytes),
		}, nil
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return JWK{}, errors.New("nil RSA public key")
		}
		eBytes := big.NewInt(int64(k.E)).Bytes()
		return JWK{
			Kty: "RSA",
			Kid: kid,
			Alg: "RS256",
			Use: "sig",
			N:   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(eBytes),
		}, nil
	default:
		return JWK{}, fmt.Errorf("unsupported public key type %T", pub)
	}
}

func SignProofES256(jwk *JWK, priv *ecdsa.PrivateKey, nonce, aud string, iat int64) (string, error) {
	if priv == nil || priv.Curve != elliptic.P256() {
		return "", errors.New("ES256 requires a P-256 private key")
	}
	hdrBytes, err := json.Marshal(jwsHeader{
		Alg: "ES256",
		Typ: "dbsc+jwt",
		JWK: jwk,
	})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(proofClaims{
		JTI: nonce,
		Aud: aud,
		IAT: iat,
	})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	rawSig := make([]byte, 64)
	r.FillBytes(rawSig[:32])
	s.FillBytes(rawSig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(rawSig), nil
}

func SignProofRS256(jwk *JWK, priv *rsa.PrivateKey, nonce, aud string, iat int64) (string, error) {
	if priv == nil {
		return "", errors.New("nil RSA private key")
	}
	if priv.N.BitLen() < minRSAModulusBits {
		return "", fmt.Errorf("RSA key modulus too small: %d bits", priv.N.BitLen())
	}
	hdrBytes, err := json.Marshal(jwsHeader{
		Alg: "RS256",
		Typ: "dbsc+jwt",
		JWK: jwk,
	})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(proofClaims{
		JTI: nonce,
		Aud: aud,
		IAT: iat,
	})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
