package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func legacyFixture(t *testing.T, root string) {
	t.Helper()
	generated, _ := generatedFiles(t)
	var manifest strings.Builder
	for _, name := range []string{"source.json", "plan.json", "policies.json", "roles.json", "http.json", "java-observations.json", "go-replay.json"} {
		body, err := os.ReadFile(filepath.Join(generated, name))
		if os.IsNotExist(err) {
			body = []byte("{}\n")
		} else if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(root, name), body, 0644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&manifest, "%x  %s\n", sha256.Sum256(body), name)
	}
	if err := os.WriteFile(filepath.Join(root, "SHA256SUMS"), []byte(manifest.String()), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "java.log"), []byte("known synthetic legacy log\n"), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestForeignReservedMetadataIsNeverReplaced(t *testing.T) {
	for _, name := range []string{"ACCEPTED.json", "STATUS.json", ownerFile} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, name)
			original := []byte(`{"operator":"keep this synthetic foreign document"}`)
			if err := os.WriteFile(path, original, 0644); err != nil {
				t.Fatal(err)
			}
			called := false
			err := withRun(root, func(stage string) (runReceipt, error) { called = true; return successfulWork(stage) })
			if err == nil || !strings.Contains(err.Error(), "left untouched") || called {
				t.Fatalf("unrecognized output accepted: %v work=%v", err, called)
			}
			body, readErr := os.ReadFile(path)
			if readErr != nil || string(body) != string(original) {
				t.Fatalf("foreign %s changed", name)
			}
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 1 {
				t.Fatalf("output changed before refusal: %v %v", entries, err)
			}
		})
	}
}

func TestEmptyOutputAndKnownOwnedRetryRemainSupported(t *testing.T) {
	root := t.TempDir()
	if err := withRun(root, successfulWork); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, ownerFile)); err != nil {
		t.Fatal(err)
	}
	if err := withRun(root, successfulWork); err != nil {
		t.Fatal("owned retry refused:", err)
	}
	// Upgrade a complete accepted pre-owner-file output without changing data.
	if err := os.Remove(filepath.Join(root, ownerFile)); err != nil {
		t.Fatal(err)
	}
	if err := withRun(root, successfulWork); err != nil {
		t.Fatal("published 0cf8a65 output refused:", err)
	}
	if err := withRun(root, func(string) (runReceipt, error) { return runReceipt{}, fmt.Errorf("invalid synthetic input") }); err == nil {
		t.Fatal("expected failed attempt")
	}
	if err := os.Remove(filepath.Join(root, ownerFile)); err != nil {
		t.Fatal(err)
	}
	if err := withRun(root, successfulWork); err != nil {
		t.Fatal("published failed-repeat history refused:", err)
	}
}

func TestForeignManifestCannotTriggerLegacyMigration(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{"SHA256SUMS": "unrelated operator manifest\n", "source.json": "unrelated operator data\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	err := withRun(root, successfulWork)
	if err == nil || !strings.Contains(err.Error(), "no files moved") {
		t.Fatalf("foreign manifest accepted: %v", err)
	}
	for name, body := range map[string]string{"SHA256SUMS": "unrelated operator manifest\n", "source.json": "unrelated operator data\n"} {
		actual, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || string(actual) != body {
			t.Fatalf("foreign %s changed", name)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("refused directory changed: %v %v", entries, err)
	}
}
