package pdprest

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

var signatureAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA}

// JWTVerifier follows RangerDefaultJwtAuthHandler's subject, expiry and
// audience checks. The configured JWKS provider takes precedence over the PEM.
type JWTVerifier struct {
	provider  string
	audiences []string
	key       *rsa.PublicKey
	mu        sync.Mutex
	keys      jose.JSONWebKeySet
	fetched   time.Time
	client    *http.Client
}

func NewJWTVerifier(provider, keyFile string, audiences []string) (*JWTVerifier, error) {
	v := &JWTVerifier{provider: provider, audiences: slices.Clone(audiences), client: &http.Client{Timeout: 5 * time.Second}}
	if provider != "" {
		u, err := url.Parse(provider)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return nil, errors.New("invalid configured JWKS URL")
		}
	}
	if keyFile != "" {
		data, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, errors.New("invalid JWT public PEM")
		}
		var key any
		switch block.Type {
		case "PUBLIC KEY":
			key, err = x509.ParsePKIXPublicKey(block.Bytes)
		case "RSA PUBLIC KEY":
			key, err = x509.ParsePKCS1PublicKey(block.Bytes)
		case "CERTIFICATE":
			var cert *x509.Certificate
			cert, err = x509.ParseCertificate(block.Bytes)
			if err == nil {
				key = cert.PublicKey
			}
		}
		if err != nil {
			return nil, err
		}
		v.key, _ = key.(*rsa.PublicKey)
		if v.key == nil {
			return nil, errors.New("Ranger JWT public key must be RSA")
		}
	}
	if keyFile == "" && provider == "" {
		return nil, errors.New("provide a JWT public key or a JWKS provider")
	}
	return v, nil
}

func (v *JWTVerifier) candidates(ctx context.Context, kid string) ([]jose.JSONWebKey, error) {
	if v.provider == "" {
		return []jose.JSONWebKey{{Key: v.key}}, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	// RemoteJWKSet refreshes for an unknown key ID (key rotation). A valid
	// cache can still serve known keys while the remote provider is offline.
	known := v.keys.Key(kid)
	if time.Since(v.fetched) >= 5*time.Minute || (kid != "" && len(known) == 0) {
		req, err := http.NewRequestWithContext(ctx, "GET", v.provider, nil)
		if err != nil {
			return nil, err
		}
		resp, err := v.client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("JWKS provider returned %s", resp.Status)
		}
		const maxSize = 4 << 20
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
		if err != nil || len(raw) > maxSize {
			return nil, errors.New("cannot read JWKS response")
		}
		var set jose.JSONWebKeySet
		if err := json.Unmarshal(raw, &set); err != nil {
			return nil, err
		}
		v.keys, v.fetched = set, time.Now()
		known = v.keys.Key(kid)
	}
	if kid == "" {
		return v.keys.Keys, nil
	}
	return known, nil
}

func (v *JWTVerifier) User(ctx context.Context, raw string) (string, error) {
	token, err := jwt.ParseSigned(raw, signatureAlgorithms)
	if err != nil {
		return "", err
	}
	if len(token.Headers) != 1 {
		return "", errors.New("expected one signed JWT")
	}
	h := token.Headers[0]
	keys, err := v.candidates(ctx, h.KeyID)
	if err != nil {
		return "", err
	}
	for _, key := range keys {
		if !key.IsPublic() || key.Use != "" && key.Use != "sig" || key.Algorithm != "" && key.Algorithm != h.Algorithm {
			continue
		}
		var claims jwt.Claims
		if err := token.Claims(key.Key, &claims); err != nil {
			continue
		}
		now := time.Now()
		if claims.Expiry != nil && !now.Before(claims.Expiry.Time()) {
			return "", errors.New("expired JWT")
		}
		// On the JWKS path Ranger also applies Nimbus DefaultJWTClaimsVerifier
		// with its default 60-second clock skew.
		if v.provider != "" && claims.NotBefore != nil && now.Add(time.Minute).Before(claims.NotBefore.Time()) {
			return "", errors.New("JWT is not yet valid")
		}
		if len(v.audiences) > 0 && !slices.ContainsFunc(v.audiences, claims.Audience.Contains) {
			return "", errors.New("incorrect JWT audience")
		}
		if strings.TrimSpace(claims.Subject) == "" {
			return "", errors.New("missing JWT subject")
		}
		return claims.Subject, nil
	}
	return "", errors.New("JWT signature did not match a trusted key")
}
