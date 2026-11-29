package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// Only these tool-generated files belong to a legacy flat output. Unrelated
// files/directories in the operator's output directory are never moved/deleted.
var legacyNames = []string{"SHA256SUMS", "go-replay.json", "source.json", "plan.json", "policies.json", "roles.json", "http.json", "java-observations.json", "java.log"}
var resultNames = []string{"definition-input.json", "rights-input.json", "source.json", "plan.json", "policies.json", "roles.json", "http.json", "java-observations.json", "go-replay.json", "receipt.json"}

type runReceipt struct {
	Schema   int    `json:"schema"`
	State    string `json:"state"`
	InputSHA string `json:"inputSHA256"`
	Requests int    `json:"requests"`
}
type acceptedRun struct {
	Schema      int    `json:"schema"`
	Run         string `json:"run"`
	ManifestSHA string `json:"manifestSHA256"`
}
type runStatus struct {
	State string `json:"state"`
	Run   string `json:"run"`
	Error string `json:"error,omitempty"`
}

func transactionRun(definition, rights, destination string) error {
	if definition == "" {
		return errors.New("-run requires -service-def")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return withRun(destination, func(stage string) (runReceipt, error) {
		var receipt runReceipt
		if err := run(definition, rights, stage, ""); err != nil {
			return receipt, err
		}
		if err := javaCommand(ctx, engineCP, projector, []string{"render", filepath.Join(stage, "source.json"), stage}, ""); err != nil {
			return receipt, err
		}
		if err := observeJava(ctx, stage, filepath.Join(stage, "java-observations.json"), filepath.Join(stage, "java.log")); err != nil {
			return receipt, err
		}
		if err := javaCommand(ctx, engineCP, projector, []string{"freeze", filepath.Join(stage, "source.json"), stage, filepath.Join(stage, "java-observations.json")}, ""); err != nil {
			return receipt, err
		}
		if err := ctx.Err(); err != nil {
			return receipt, err
		}
		if err := replayCorpus(stage, false, true); err != nil {
			return receipt, err
		}
		var p plan
		var suite httpSuite
		if err := readJSONFile(filepath.Join(stage, "plan.json"), &p); err != nil {
			return receipt, err
		}
		if err := readJSONFile(filepath.Join(stage, "http.json"), &suite); err != nil {
			return receipt, err
		}
		if err := ctx.Err(); err != nil {
			return receipt, err
		}
		return runReceipt{Schema: 1, State: "accepted", InputSHA: p.InputSHA, Requests: len(suite.Cases)}, nil
	})
}

func withRun(destination string, work func(string) (runReceipt, error)) (retErr error) {
	root, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(root, 0755); err != nil {
		return err
	}
	lock := filepath.Join(root, ".run-lock")
	if err = os.Mkdir(lock, 0700); err != nil {
		return fmt.Errorf("output is busy or has an interrupted run lock at %s; no new run was accepted: %w", lock, err)
	}
	defer func() {
		if err := os.Remove(lock); err != nil {
			fmt.Fprintln(os.Stderr, "output lock needs manual inspection:", err)
		}
	}()
	if err = os.Remove(filepath.Join(root, "ACCEPTED.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = os.MkdirAll(filepath.Join(root, "runs"), 0755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Join(root, "runs"), "run-")
	if err != nil {
		return err
	}
	relative := "runs/" + filepath.Base(stage)
	defer func() {
		if retErr != nil {
			statusErr := atomicJSON(filepath.Join(root, "STATUS.json"), runStatus{State: "failed", Run: relative, Error: trimMessage(retErr)})
			if statusErr != nil {
				retErr = errors.Join(retErr, statusErr)
			}
		}
	}()
	if err = atomicJSON(filepath.Join(root, "STATUS.json"), runStatus{State: "running", Run: relative}); err != nil {
		return err
	}
	if err = archiveLegacy(root); err != nil {
		return err
	}
	receipt, err := work(stage)
	if err != nil {
		return err
	}
	if receipt.Schema != 1 || receipt.State != "accepted" || receipt.Requests <= 0 || len(receipt.InputSHA) != 64 {
		return errors.New("work did not produce a complete acceptance receipt")
	}
	if err = write(filepath.Join(stage, "receipt.json"), receipt); err != nil {
		return err
	}
	if err = writeSums(stage); err != nil {
		return err
	}
	manifest, err := os.ReadFile(filepath.Join(stage, "SHA256SUMS"))
	if err != nil {
		return err
	}
	pointer := acceptedRun{Schema: 1, Run: relative, ManifestSHA: fmt.Sprintf("%x", sha256.Sum256(manifest))}
	// Publish last. A failed/partial run has no current acceptance marker.
	if err = atomicJSON(filepath.Join(root, "STATUS.json"), runStatus{State: "verified", Run: relative}); err != nil {
		return err
	}
	if err = atomicJSON(filepath.Join(root, "ACCEPTED.json"), pointer); err != nil {
		return err
	}
	fmt.Printf("SERVICEDEF_ACCEPTED %s run=%s manifest=%s\n", filepath.Join(root, "ACCEPTED.json"), relative, pointer.ManifestSHA)
	return nil
}

func archiveLegacy(root string) error {
	var present []string
	for _, name := range legacyNames {
		info, err := os.Lstat(filepath.Join(root, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("legacy generated path is not a regular file: %s", name)
		}
		present = append(present, name)
	}
	if len(present) == 0 {
		return nil
	}
	archive, err := os.MkdirTemp(filepath.Join(root, "runs"), "legacy-")
	if err != nil {
		return err
	}
	for _, name := range present {
		if err = os.Rename(filepath.Join(root, name), filepath.Join(archive, name)); err != nil {
			return err
		}
	}
	fmt.Printf("SERVICEDEF_LEGACY_ARCHIVED %s (historical data, not current acceptance)\n", archive)
	return nil
}

func atomicJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".pending-")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if _, err = file.Write(append(data, '\n')); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}

func writeSums(dir string) error {
	var lines []string
	for _, name := range resultNames {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		lines = append(lines, fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name))
	}
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(lines, "")), 0644)
}

func checkSums(dir string) error {
	var receipt runReceipt
	if err := readJSONFile(filepath.Join(dir, "receipt.json"), &receipt); err != nil {
		return fmt.Errorf("complete run receipt required: %w", err)
	}
	if receipt.Schema != 1 || receipt.State != "accepted" || receipt.Requests <= 0 {
		return errors.New("not a complete acceptance receipt")
	}
	data, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 || !slices.Contains(resultNames, parts[1]) || seen[parts[1]] || len(parts[0]) != 64 {
			return errors.New("invalid or incomplete SHA256SUMS")
		}
		if _, err = hex.DecodeString(parts[0]); err != nil {
			return err
		}
		seen[parts[1]] = true
		body, err := os.ReadFile(filepath.Join(dir, parts[1]))
		if err != nil {
			return err
		}
		if fmt.Sprintf("%x", sha256.Sum256(body)) != parts[0] {
			return fmt.Errorf("artifact changed: %s", parts[1])
		}
	}
	if len(seen) != len(resultNames) {
		return errors.New("incomplete SHA256SUMS coverage")
	}
	return nil
}

func acceptedDirectory(root string) (string, error) {
	var pointer acceptedRun
	err := readJSONFile(filepath.Join(root, "ACCEPTED.json"), &pointer)
	if errors.Is(err, os.ErrNotExist) {
		if _, statusErr := os.Stat(filepath.Join(root, "STATUS.json")); statusErr == nil {
			return "", errors.New("latest run is not accepted; inspect STATUS.json and historical runs")
		}
		return root, nil // Explicit historical generation, still fully reverified.
	}
	if err != nil {
		return "", err
	}
	parts := strings.Split(pointer.Run, "/")
	if pointer.Schema != 1 || len(parts) != 2 || parts[0] != "runs" || !strings.HasPrefix(parts[1], "run-") || parts[1] != filepath.Base(parts[1]) || strings.ContainsAny(parts[1], "\\:") {
		return "", errors.New("invalid acceptance pointer")
	}
	dir := filepath.Join(root, filepath.FromSlash(pointer.Run))
	data, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return "", err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != pointer.ManifestSHA {
		return "", errors.New("accepted generation manifest changed")
	}
	return dir, nil
}
