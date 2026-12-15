package ssf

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
)

const minRSAModulusBits = 2048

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

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type KeySetProvider interface {
	LookupKey(ctx context.Context, issuer, kid string) (JWK, error)
}

type StaticKeySetProvider struct {
	Keys []JWK
}

func (p StaticKeySetProvider) LookupKey(_ context.Context, _ string, kid string) (JWK, error) {
	if kid == "" {
		if len(p.Keys) == 1 {
			return p.Keys[0], nil
		}
		return JWK{}, errors.New("kid is required when multiple keys are configured")
	}
	for _, k := range p.Keys {
		if k.Kid == kid {
			return k, nil
		}
	}
	return JWK{}, fmt.Errorf("jwk kid %q not found", kid)
}

type AsymmetricVerifier struct {
	Keys KeySetProvider
}

func (v AsymmetricVerifier) Verify(rawToken string) (SETClaims, *DeliveryError) {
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
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return SETClaims{}, &DeliveryError{
			Err:         ErrAuthenticationFailed,
			Description: "unsupported or disallowed JWS algorithm",
		}
	}
	if v.Keys == nil {
		return SETClaims{}, &DeliveryError{
			Err:         ErrAuthenticationFailed,
			Description: "key set provider not configured",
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

	jwk, err := v.Keys.LookupKey(context.Background(), claims.Iss, hdr.Kid)
	if err != nil {
		return SETClaims{}, &DeliveryError{
			Err:         ErrAuthenticationFailed,
			Description: "unable to resolve verification key",
		}
	}
	if jwk.Use != "" && jwk.Use != "sig" {
		return SETClaims{}, &DeliveryError{
			Err:         ErrAuthenticationFailed,
			Description: "jwk is not permitted for signature verification",
		}
	}
	if jwk.Alg != "" && jwk.Alg != hdr.Alg {
		return SETClaims{}, &DeliveryError{
			Err:         ErrAuthenticationFailed,
			Description: "jwk algorithm does not match JWS header",
		}
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return SETClaims{}, &DeliveryError{
			Err:         ErrAuthenticationFailed,
			Description: "invalid JWS signature encoding",
		}
	}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch hdr.Alg {
	case "RS256":
		pub, err := parseRSAPublicKey(jwk)
		if err != nil {
			return SETClaims{}, &DeliveryError{
				Err:         ErrAuthenticationFailed,
				Description: err.Error(),
			}
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return SETClaims{}, &DeliveryError{
				Err:         ErrAuthenticationFailed,
				Description: "SET RS256 signature verification failed",
			}
		}
	case "ES256":
		pub, err := parseECDSAP256PublicKey(jwk)
		if err != nil {
			return SETClaims{}, &DeliveryError{
				Err:         ErrAuthenticationFailed,
				Description: err.Error(),
			}
		}
		if len(sig) != 64 {
			return SETClaims{}, &DeliveryError{
				Err:         ErrAuthenticationFailed,
				Description: "invalid ES256 raw signature length",
			}
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return SETClaims{}, &DeliveryError{
				Err:         ErrAuthenticationFailed,
				Description: "SET ES256 signature verification failed",
			}
		}
	}

	return claims, nil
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
		return nil, fmt.Errorf("RSA key modulus too small: %d bits", n.BitLen())
	}
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() {
		return nil, errors.New("RSA exponent out of range")
	}
	eVal := eBig.Int64()
	if eVal < 3 || eVal > 1<<31-1 {
		return nil, errors.New("RSA exponent out of valid bounds")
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

func SignRS256(claims SETClaims, kid string, priv *rsa.PrivateKey) (string, error) {
	if priv == nil {
		return "", errors.New("nil RSA private key")
	}
	if priv.N.BitLen() < minRSAModulusBits {
		return "", fmt.Errorf("RSA key modulus too small: %d bits", priv.N.BitLen())
	}
	hdrBytes, err := json.Marshal(jwsHeader{Alg: "RS256", Typ: "secevent+jwt", Kid: kid})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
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

func SignES256(claims SETClaims, kid string, priv *ecdsa.PrivateKey) (string, error) {
	if priv == nil || priv.Curve != elliptic.P256() {
		return "", errors.New("ES256 requires a P-256 private key")
	}
	hdrBytes, err := json.Marshal(jwsHeader{Alg: "ES256", Typ: "secevent+jwt", Kid: kid})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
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

func JWKFromPublicKey(kid string, pub any) (JWK, error) {
	switch k := pub.(type) {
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
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() || k.X == nil || k.Y == nil {
			return JWK{}, errors.New("EC JWK requires a valid P-256 public key")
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
	default:
		return JWK{}, fmt.Errorf("unsupported public key type %T", pub)
	}
}
