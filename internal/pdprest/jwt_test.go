package pdprest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestJWTSignaturesAndKeyRotation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "issuer.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)}), 0600); err != nil {
		t.Fatal(err)
	}
	sign := func(k *rsa.PrivateKey, kid string, c jwt.Claims) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, (&jose.SignerOptions{}).WithHeader("kid", kid))
		if err != nil {
			t.Fatal(err)
		}
		token, err := jwt.Signed(signer).Claims(c).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	second, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemVerifier, err := NewJWTVerifier("", file, []string{"gp"})
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.Claims{Subject: "alice", Audience: jwt.Audience{"second", "gp"}}
	first := sign(key, "one", claims)
	if u, e := pemVerifier.User(t.Context(), first); e != nil || u != "alice" {
		t.Fatal(u, e)
	}
	for _, c := range []jwt.Claims{{Subject: "alice"}, {Subject: "alice", Audience: claims.Audience, Expiry: jwt.NewNumericDate(time.Now().Add(-time.Minute))}, {Audience: claims.Audience}} {
		if _, err := pemVerifier.User(t.Context(), sign(key, "one", c)); err == nil {
			t.Fatalf("unexpected valid claims %+v", c)
		}
	}
	if _, err := pemVerifier.User(t.Context(), sign(second, "one", claims)); err == nil {
		t.Fatal("accepted a different signer")
	}
	set := make(chan jose.JSONWebKey, 2)
	set <- jose.JSONWebKey{Key: &key.PublicKey, KeyID: "one", Use: "sig"}
	set <- jose.JSONWebKey{Key: &second.PublicKey, KeyID: "two", Use: "sig"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case k := <-set:
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k}})
		default:
			http.Error(w, "unexpected reload", 500)
		}
	}))
	defer server.Close()
	v, err := NewJWTVerifier(server.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{first, first, sign(second, "two", claims)} {
		if u, err := v.User(t.Context(), token); err != nil || u != "alice" {
			t.Fatal(u, err)
		}
	}
	handler := Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if AuthenticatedCaller(r) != "alice" {
			t.Error("incorrect effective user")
		}
	}), JWTMethod(pemVerifier))
	for _, test := range []struct {
		value  string
		status int
	}{{"Bearer " + first, 200}, {"Bearer bad", 401}, {"", 401}} {
		req := httptest.NewRequest("POST", "/authz/v1/authorize?doAs=other", nil)
		req.Header.Set("Authorization", test.value)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != test.status || test.status == 401 && rec.Header().Get("WWW-Authenticate") == "" {
			t.Fatal(rec.Code, rec.Header())
		}
	}
}
