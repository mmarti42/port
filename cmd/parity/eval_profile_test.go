package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/authz"
)

func TestEvalContractChecksBothCompleteResponses(t *testing.T) {
	version := int64(7)
	profile := evalExpectation{ApacheDecision: "ALLOW", ApachePolicy: authz.PolicyInfo{ID: 19, Version: &version}, GoPolicy: authz.PolicyInfo{ID: 23, Version: &version}}
	const original = `{"requestId":"read","decision":"ALLOW","permissions":{"select":{"permission":"select","access":{"decision":"ALLOW","policy":{"id":19,"version":7}}}}}`
	projected, err := profile.checkReference("read", json.RawMessage(original))
	if err != nil {
		t.Fatal(err)
	}
	const blocked = `{"requestId":"read","decision":"DENY","reason":"JavaScript execution is disabled","permissions":{"select":{"permission":"select","access":{"decision":"DENY","reason":"JavaScript execution is disabled","policy":{"id":23,"version":7}}}}}`
	got, want, err := comparisonJSON(projected, json.RawMessage(blocked))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("unexpected native contract: %s, %v", got, err)
	}
	for _, changed := range []string{
		strings.Replace(original, `"id":19`, `"id":20`, 1),
		strings.Replace(original, `"version":7`, `"version":8`, 1),
		strings.Replace(original, `"decision":"ALLOW"`, `"decision":"DENY"`, 1),
		strings.Replace(original, `"requestId":"read"`, `"requestId":"read","reason":"extra"`, 1),
	} {
		if _, err := profile.checkReference("read", json.RawMessage(changed)); err == nil {
			t.Fatalf("accepted a changed Apache response: %s", changed)
		}
	}
}

func TestOrdinaryApacheSuiteRejectsProductExceptions(t *testing.T) {
	dir := t.TempDir()
	manifest, observations := filepath.Join(dir, "cases.json"), filepath.Join(dir, "java.json")
	if err := os.WriteFile(manifest, []byte(`[{"evalDenials":{"some request":{}}}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(observations, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	err := compareAuthorization(manifest, observations, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "separate eval profile") {
		t.Fatalf("ordinary Java comparison accepted a product exception: %v", err)
	}
}
