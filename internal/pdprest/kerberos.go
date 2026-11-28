package pdprest

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
)

type principalKey struct{}

func AuthenticatedCaller(r *http.Request) string {
	caller, _ := r.Context().Value(principalKey{}).(string)
	return caller
}

// Negotiate verifies a Kerberos ticket and returns the mutual-authentication
// token to the client. Ranger's default mapping keeps the primary component.
func Negotiate(next http.Handler, accept func([]byte) (string, []byte, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := r.Header.Get("Authorization")
		scheme, encoded, _ := strings.Cut(value, " ")
		challenge := "Negotiate"
		if strings.EqualFold(scheme, "Negotiate") {
			if token, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded)); err == nil && len(token) > 0 {
				principal, reply, err := accept(token)
				if len(reply) > 0 {
					challenge += " " + base64.StdEncoding.EncodeToString(reply)
					w.Header().Set("WWW-Authenticate", challenge)
				}
				if err == nil {
					user, _, _ := strings.Cut(principal, "@")
					user, _, _ = strings.Cut(user, "/")
					if user != "" {
						next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, user)))
						return
					}
				}
			}
		}
		w.Header().Set("WWW-Authenticate", challenge)
		failure(w, 401, "Authentication required")
	})
}
