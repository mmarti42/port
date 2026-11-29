package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const ownerFile = ".servicedef-corpus.json"

var runPath = regexp.MustCompile(`^runs/run-[0-9]+$`)

// A fresh output may contain unrelated files. Claim only our format, before
// replacing reserved metadata. All failed recognition paths leave files intact.
func claimOutput(root string) error {
	if info, err := os.Lstat(filepath.Join(root, "runs")); err == nil && !info.IsDir() {
		return errors.New("reserved output path runs is not a regular directory; left untouched")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	owned := false
	var owner map[string]json.RawMessage
	exists, err := reservedJSON(root, ownerFile, &owner)
	if err != nil {
		return err
	}
	if exists {
		var format string
		var schema int
		_ = json.Unmarshal(owner["format"], &format)
		_ = json.Unmarshal(owner["schema"], &schema)
		if len(owner) != 2 || format != "ranger-servicedef-corpus-output" || schema != 1 {
			return fmt.Errorf("reserved output metadata %s is not recognized; left untouched", ownerFile)
		}
		owned = true
	}
	var accepted map[string]json.RawMessage
	hasAccepted, err := reservedJSON(root, "ACCEPTED.json", &accepted)
	if err != nil {
		return err
	}
	if hasAccepted {
		if len(accepted) != 3 || accepted["schema"] == nil || accepted["run"] == nil || accepted["manifestSHA256"] == nil {
			return errors.New("reserved output metadata ACCEPTED.json is not recognized; left untouched")
		}
		var pointer acceptedRun
		if err = readJSONFile(filepath.Join(root, "ACCEPTED.json"), &pointer); err != nil || !runPath.MatchString(pointer.Run) {
			return errors.New("reserved output metadata ACCEPTED.json is not recognized; left untouched")
		}
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(pointer.Run)))
		if err != nil || !info.IsDir() {
			return errors.New("reserved output metadata ACCEPTED.json has no recognized run; left untouched")
		}
		dir, err := acceptedDirectory(root)
		if err != nil {
			return fmt.Errorf("reserved output metadata ACCEPTED.json is not recognized; left untouched: %w", err)
		}
		if err = checkSums(dir); err != nil {
			return fmt.Errorf("existing acceptance cannot be recognized; left untouched: %w", err)
		}
		owned = true
	}
	var status map[string]json.RawMessage
	hasStatus, err := reservedJSON(root, "STATUS.json", &status)
	if err != nil {
		return err
	}
	if hasStatus {
		var state, run string
		var typed runStatus
		if err = readJSONFile(filepath.Join(root, "STATUS.json"), &typed); err != nil {
			return errors.New("reserved output metadata STATUS.json is not recognized; left untouched")
		}
		_ = json.Unmarshal(status["state"], &state)
		_ = json.Unmarshal(status["run"], &run)
		for key := range status {
			if key != "state" && key != "run" && key != "error" {
				return errors.New("reserved output metadata STATUS.json is not recognized; left untouched")
			}
		}
		if !slices.Contains([]string{"running", "failed", "verified"}, state) || !runPath.MatchString(run) {
			return errors.New("reserved output metadata STATUS.json is not recognized; left untouched")
		}
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(run)))
		if err != nil || !info.IsDir() {
			return errors.New("reserved output metadata STATUS.json has no recognized run; left untouched")
		}
		// Upgrade a pre-owner-file output after a failed repeat only when a
		// complete historical generation establishes the previous tool format.
		if !owned {
			entries, _ := os.ReadDir(filepath.Join(root, "runs"))
			for _, entry := range entries {
				if entry.IsDir() && runPath.MatchString("runs/"+entry.Name()) && checkSums(filepath.Join(root, "runs", entry.Name())) == nil {
					owned = true
					break
				}
			}
		}
		if !owned {
			return errors.New("reserved output metadata STATUS.json has no ownership/history proof; left untouched; choose a fresh output directory")
		}
	}
	if _, err = recognizedLegacy(root); err != nil {
		return err
	}
	if !exists {
		return atomicJSON(filepath.Join(root, ownerFile), map[string]any{"format": "ranger-servicedef-corpus-output", "schema": 1})
	}
	return nil
}

func reservedJSON(root, name string, target any) (bool, error) {
	path := filepath.Join(root, name)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return true, fmt.Errorf("reserved output metadata %s is not a regular file; left untouched", name)
	}
	if err = readJSONFile(path, target); err != nil {
		return true, fmt.Errorf("reserved output metadata %s is not recognized; left untouched: %w", name, err)
	}
	return true, nil
}

// A legacy output is not identified by filenames alone. Its complete known
// seven-file manifest, hashes and synthetic-source markers must agree.
func recognizedLegacy(root string) ([]string, error) {
	path := filepath.Join(root, "SHA256SUMS")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("unrecognized legacy SHA256SUMS; left untouched")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	known := []string{"source.json", "plan.json", "policies.json", "roles.json", "http.json", "java-observations.json", "go-replay.json"}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 || !slices.Contains(known, parts[1]) || seen[parts[1]] || len(parts[0]) != 64 {
			return nil, errors.New("unrecognized legacy manifest; no files moved")
		}
		if _, err = hex.DecodeString(parts[0]); err != nil {
			return nil, errors.New("unrecognized legacy hash; no files moved")
		}
		file := filepath.Join(root, parts[1])
		stat, err := os.Lstat(file)
		if err != nil || !stat.Mode().IsRegular() {
			return nil, fmt.Errorf("legacy artifact %s is not a regular file; no files moved", parts[1])
		}
		body, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if fmt.Sprintf("%x", sha256.Sum256(body)) != parts[0] {
			return nil, fmt.Errorf("legacy artifact %s changed; no files moved", parts[1])
		}
		seen[parts[1]] = true
	}
	if len(seen) != len(known) {
		return nil, errors.New("unrecognized incomplete legacy manifest; no files moved")
	}
	var source struct{ ServiceName, CasePrefix string }
	var p plan
	if err = readJSONFile(filepath.Join(root, "source.json"), &source); err != nil {
		return nil, err
	}
	if err = readJSONFile(filepath.Join(root, "plan.json"), &p); err != nil {
		return nil, err
	}
	var definition struct{ Name string }
	_ = json.Unmarshal(p.Definition, &definition)
	if source.ServiceName != "gpdb_dev" || source.CasePrefix != "USR" || definition.Name != "greenplum" || len(p.InputSHA) != 64 {
		return nil, errors.New("unrecognized legacy synthetic source; no files moved")
	}
	var present []string
	for _, name := range legacyNames {
		info, err := os.Lstat(filepath.Join(root, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("legacy generated path is not a regular file: %s", name)
		}
		present = append(present, name)
	}
	return present, nil
}
