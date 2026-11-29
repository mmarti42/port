package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func successfulWork(stage string) (runReceipt, error) {
	for _, name := range resultNames {
		if name == "receipt.json" {
			continue
		}
		if err := os.WriteFile(filepath.Join(stage, name), []byte("{\"synthetic\":true}\n"), 0644); err != nil {
			return runReceipt{}, err
		}
	}
	return runReceipt{1, "accepted", strings.Repeat("a", 64), 32}, nil
}

func TestFailedRepeatDoesNotRetainCurrentAcceptance(t *testing.T) {
	root := t.TempDir()
	if err := withRun(root, successfulWork); err != nil {
		t.Fatal(err)
	}
	accepted, err := acceptedDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(accepted, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	if err = withRun(root, func(stage string) (runReceipt, error) {
		if err := os.WriteFile(filepath.Join(stage, "source.json"), []byte("partial"), 0644); err != nil {
			return runReceipt{}, err
		}
		return runReceipt{}, errors.New("invalid new definition")
	}); err == nil {
		t.Fatal("invalid repeat passed")
	}
	if _, err = os.Stat(filepath.Join(root, "ACCEPTED.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old acceptance still current")
	}
	if _, err = acceptedDirectory(root); err == nil {
		t.Fatal("failed current output accepted")
	}
	if err = checkSums(accepted); err != nil {
		t.Fatal("historical accepted data damaged:", err)
	}
	after, _ := os.ReadFile(filepath.Join(accepted, "SHA256SUMS"))
	if string(after) != string(manifest) {
		t.Fatal("history changed")
	}
	var status runStatus
	if err = readJSONFile(filepath.Join(root, "STATUS.json"), &status); err != nil || status.State != "failed" {
		t.Fatalf("%+v %v", status, err)
	}
	if _, err = os.Stat(filepath.Join(root, status.Run, "SHA256SUMS")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial result gained a complete manifest")
	}
}

func TestConcurrentAttemptsCannotMixOrPublishSecondRun(t *testing.T) {
	root := t.TempDir()
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- withRun(root, func(stage string) (runReceipt, error) { close(started); <-release; return successfulWork(stage) })
	}()
	<-started
	if err := withRun(root, successfulWork); err == nil || !strings.Contains(err.Error(), "output is busy") {
		t.Fatalf("second run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "ACCEPTED.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("running result published acceptance")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	dir, err := acceptedDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = checkSums(dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(root, "runs"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("concurrent run wrote a generation: %d %v", len(entries), err)
	}
}

func TestLegacyMigrationPreservesKnownFilesAndUserData(t *testing.T) {
	root := t.TempDir()
	for _, name := range legacyNames {
		if err := os.WriteFile(filepath.Join(root, name), []byte("old "+name), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "operator-notes.txt"), []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := withRun(root, func(string) (runReceipt, error) { return runReceipt{}, errors.New("invalid repeat") }); err == nil {
		t.Fatal("invalid repeat passed")
	}
	for _, name := range legacyNames {
		if _, err := os.Stat(filepath.Join(root, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("legacy artifact remained current: %s", name)
		}
	}
	files, err := filepath.Glob(filepath.Join(root, "runs", "legacy-*", "SHA256SUMS"))
	if err != nil || len(files) != 1 {
		t.Fatalf("history not preserved: %v %v", files, err)
	}
	data, err := os.ReadFile(filepath.Join(root, "operator-notes.txt"))
	if err != nil || string(data) != "keep" {
		t.Fatal("unrelated operator data changed")
	}
}

func TestManifestCoverageAndPointerCannotBeForgedByOmission(t *testing.T) {
	root := t.TempDir()
	if err := withRun(root, successfulWork); err != nil {
		t.Fatal(err)
	}
	dir, err := acceptedDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "SHA256SUMS"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = acceptedDirectory(root); err == nil {
		t.Fatal("changed manifest accepted")
	}
	if err = checkSums(dir); err == nil {
		t.Fatal("empty manifest accepted")
	}
}
