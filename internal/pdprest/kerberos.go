package pdprest

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"

	"github.com/mmarti42/port/internal/kerberos"
)

type principalKey struct{}

func AuthenticatedCaller(r *http.Request) string {
	caller, _ := r.Context().Value(principalKey{}).(string)
	return caller
}

// Negotiate verifies a Kerberos ticket. Ranger's default name mapping uses the primary component.
func Negotiate(next http.Handler, accept func([]byte) (string, []byte, error)) http.Handler {
	return Authenticate(next, KerberosMethod(accept))
}

// Each method can authenticate, reject its own credentials or skip the request.
type Method struct {
	challenge string
	check     func(*http.Request) (user, reply string, attempted bool)
}

func HeaderMethod(c Caller) Method {
	return Method{check: func(r *http.Request) (string, string, bool) { user := c(r); return user, "", user != "" }}
}

func JWTMethod(v *JWTVerifier) Method {
	const challenge = `Bearer realm="Ranger PDP"`
	return Method{challenge: challenge, check: func(r *http.Request) (string, string, bool) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			return "", "", false
		}
		user, err := v.User(r.Context(), raw)
		if err != nil {
			return "", challenge + `, error="invalid_token"`, true
		}
		return user, "", true
	}}
}

func KerberosMethod(accept func([]byte) (string, []byte, error)) Method {
	return KerberosMethodWithRules(accept, nil)
}

func KerberosMethodWithRules(accept func([]byte) (string, []byte, error), rules *kerberos.NameRules) Method {
	return Method{challenge: "Negotiate", check: func(r *http.Request) (string, string, bool) {
		encoded, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Negotiate ")
		if !ok {
			return "", "", false
		}
		token := decodeNegotiateToken(encoded)
		if len(token) == 0 {
			return "", "Negotiate", true
		}
		principal, response, err := accept(token)
		reply := ""
		if len(response) > 0 {
			reply = "Negotiate " + base64.StdEncoding.EncodeToString(response)
		}
		if err != nil {
			if reply == "" {
				reply = "Negotiate"
			}
			return "", reply, true
		}
		user, err := rules.Map(principal)
		if err != nil {
			return "", "Negotiate", true
		}
		return user, reply, true
	}}
}

// Commons Codec's decodeBase64 accepts either alphabet, optional padding and
// ignored separators. Authentication always verifies the decoded GSS token.
func decodeNegotiateToken(encoded string) []byte {
	if token, err := base64.StdEncoding.DecodeString(encoded); err == nil {
		return token
	}
	beforePadding, _, _ := strings.Cut(encoded, "=")
	normalized := strings.Map(func(r rune) rune {
		switch {
		case r == '-':
			return '+'
		case r == '_':
			return '/'
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '/':
			return r
		default:
			return -1
		}
	}, beforePadding)
	// A single remaining sextet contains no complete output byte.
	if len(normalized)%4 == 1 {
		normalized = normalized[:len(normalized)-1]
	}
	token, _ := base64.RawStdEncoding.DecodeString(normalized)
	return token
}

func Authenticate(next http.Handler, methods ...Method) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, m := range methods {
			user, reply, attempted := m.check(r)
			if !attempted {
				continue
			}
			if reply != "" {
				w.Header().Set("WWW-Authenticate", reply)
			}
			if user == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, user)))
			return
		}
		for _, m := range methods {
			if m.challenge != "" {
				w.Header().Add("WWW-Authenticate", m.challenge)
			}
		}
		w.Header().Set("Content-Type", "application/json;charset=ISO-8859-1")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"code":"UNAUTHORIZED","message":"Authentication required"}`)
	})
}
