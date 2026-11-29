package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

type responseNode struct {
	Status      int
	ContentType string
	JSON        any
}
type httpCase struct {
	Name, Path, Caller, Body string
	Expected                 responseNode
	ExpectedGo               json.RawMessage
}
type httpSuite struct {
	Snapshot, RolesFile string
	Cases               []httpCase
}
type javaObservation struct {
	Name        string
	Status      int
	ContentType string
	JSON        any
	RawBody     string
}

const engineCP = "/oracle/classes:/oracle/resources:/oracle/extra:/oracle/delta-resources:/oracle/lib/*:/oracle/jupiter.jar"
const projector = "org.apache.ranger.plugin.policyengine.ObjectRightsHttpCorpus"

func node(value any) (any, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var result any
	err = decode(data, &result)
	return result, err
}

func sameNode(actual, expected any) bool {
	a, err := node(actual)
	if err != nil {
		return false
	}
	b, err := node(expected)
	return err == nil && reflect.DeepEqual(a, b)
}

// Reconstruct every generated input from the original local definition/matrix.
// The stored source, policy and role documents cannot independently grant authority.
func validateGenerated(dir string, suite httpSuite) (plan, error) {
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }
	var p plan
	raw, err := read("definition-input.json")
	if err != nil {
		return p, fmt.Errorf("original definition input: %w", err)
	}
	rights, err := read("rights-input.json")
	if err != nil {
		return p, err
	}
	var explicit matrix
	if err = decode(rights, &explicit); err != nil {
		return p, err
	}
	p, def, err := prepare(raw, explicit)
	if err != nil {
		return p, err
	}
	p.RightsSHA = fmt.Sprintf("%x", sha256.Sum256(rights))
	var provenance plan
	if err = readJSONFile(filepath.Join(dir, "plan.json"), &provenance); err != nil {
		return p, err
	}
	if provenance.InputKind == "wrapper.serviceDef" {
		if len(provenance.InputSHA) != 64 {
			return p, errors.New("invalid original wrapper provenance hash")
		}
		if _, err = hex.DecodeString(provenance.InputSHA); err != nil {
			return p, err
		}
		p.InputKind, p.InputSHA = provenance.InputKind, provenance.InputSHA
	}
	expected := buildSource(p, def)
	var storedPlan, storedSource, storedPolicies, storedRoles any
	for name, target := range map[string]*any{"plan.json": &storedPlan, "source.json": &storedSource, "policies.json": &storedPolicies, "roles.json": &storedRoles} {
		data, err := read(name)
		if err != nil {
			return p, err
		}
		if err = decode(data, target); err != nil {
			return p, fmt.Errorf("%s: %w", name, err)
		}
	}
	if !sameNode(storedPlan, p) || !sameNode(storedSource, expected) {
		return p, errors.New("plan/source differs from the complete regenerated definition and rights inputs")
	}
	policyNode, err := node(expected)
	if err != nil {
		return p, err
	}
	policies := policyNode.(map[string]any)
	for _, key := range []string{"tests", "oracleOnly", "roles", "casePrefix"} {
		delete(policies, key)
	}
	if !sameNode(storedPolicies, policies) || !sameNode(storedRoles, expected["roles"]) {
		return p, errors.New("policies/roles differ from the regenerated synthetic inputs")
	}
	if suite.Snapshot != "policies.json" || suite.RolesFile != "roles.json" {
		return p, errors.New("unexpected corpus document names")
	}
	want := map[string]int{"/authz/v1/authorize": 0, "/authz/v1/authorizeMulti": 0, "/authz/v1/permissions": 0}
	for _, rights := range p.Objects {
		n := len(rights)
		want["/authz/v1/authorize"] += 4 * n * n
		if n > 1 {
			want["/authz/v1/authorize"] += 4 * n
		}
		want["/authz/v1/authorizeMulti"] += 2 * n
		want["/authz/v1/permissions"] += 2 * n
	}
	actual := map[string]int{"/authz/v1/authorize": 0, "/authz/v1/authorizeMulti": 0, "/authz/v1/permissions": 0}
	seen := map[string]bool{}
	for _, row := range suite.Cases {
		if row.Name == "" || seen[row.Name] || len(row.ExpectedGo) > 0 {
			return p, errors.New("empty/duplicate case or forbidden ExpectedGo")
		}
		seen[row.Name] = true
		actual[row.Path]++
		if row.Expected.Status != 200 || row.Expected.ContentType != "application/json" || row.Expected.JSON == nil {
			return p, fmt.Errorf("%s: incomplete genuine Java response", row.Name)
		}
	}
	if !reflect.DeepEqual(actual, want) {
		return p, fmt.Errorf("incomplete generated coverage: got %v, require %v", actual, want)
	}
	return p, nil
}

func validateCorpus(dir string, suite httpSuite, fresh bool) error {
	p, err := validateGenerated(dir, suite)
	if err != nil {
		return err
	}
	var receipt runReceipt
	if receiptErr := readJSONFile(filepath.Join(dir, "receipt.json"), &receipt); receiptErr == nil {
		if receipt.InputSHA != p.InputSHA || receipt.Requests != len(suite.Cases) {
			return errors.New("receipt differs from the regenerated input and complete request count")
		}
	} else if !errors.Is(receiptErr, os.ErrNotExist) {
		return receiptErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	// This unchanged projector validates every ordered request, not merely counts.
	if err := javaCommand(ctx, engineCP, projector, []string{"check", filepath.Join(dir, "source.json"), dir}, ""); err != nil {
		return fmt.Errorf("generated HTTP requests: %w", err)
	}
	var observations []javaObservation
	data, err := os.ReadFile(filepath.Join(dir, "java-observations.json"))
	if err != nil {
		return err
	}
	if err = decode(data, &observations); err != nil {
		return err
	}
	if err = compareJava(suite, observations); err != nil {
		return err
	}
	if fresh {
		temp, err := os.MkdirTemp("", "servicedef-fresh-java-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(temp)
		result := filepath.Join(temp, "java.json")
		if err = observeJava(ctx, dir, result, filepath.Join(temp, "java.log")); err != nil {
			return fmt.Errorf("fresh genuine Ranger reference: %w", err)
		}
		data, err = os.ReadFile(result)
		if err != nil {
			return err
		}
		var current []javaObservation
		if err = decode(data, &current); err != nil {
			return err
		}
		if err = compareJava(suite, current); err != nil {
			return fmt.Errorf("fresh genuine Ranger reference: %w", err)
		}
		fmt.Printf("SERVICEDEF_JAVA_RECHECK %d full fresh HTTP responses match\n", len(current))
	}
	return nil
}

func compareJava(suite httpSuite, rows []javaObservation) error {
	if len(rows) != len(suite.Cases) {
		return fmt.Errorf("Java response coverage %d/%d", len(rows), len(suite.Cases))
	}
	for i, row := range rows {
		test := suite.Cases[i]
		if row.Name != test.Name || row.Status != test.Expected.Status || row.ContentType != test.Expected.ContentType || !sameNode(row.JSON, test.Expected.JSON) {
			return fmt.Errorf("%s: expected status/full JSON differs from its Java observation", test.Name)
		}
		var wire any
		if err := decode([]byte(row.RawBody), &wire); err != nil || !sameNode(wire, row.JSON) {
			return fmt.Errorf("%s: Java response JSON differs from its actual raw HTTP body", test.Name)
		}
	}
	return nil
}

func javaCommand(ctx context.Context, cp, class string, args []string, log string) error {
	commandArgs := []string{"--add-opens", "java.base/java.lang=ALL-UNNAMED", "-Duser.timezone=UTC", "-cp", cp, class}
	command := exec.CommandContext(ctx, "java", append(commandArgs, args...)...)
	output, err := command.CombinedOutput()
	if log != "" {
		if writeErr := os.WriteFile(log, output, 0644); writeErr != nil {
			return writeErr
		}
	}
	if err != nil {
		if len(output) > 8192 {
			output = output[len(output)-8192:]
		}
		return fmt.Errorf("%s: %w\n%s", class, err, output)
	}
	return nil
}

// EmbeddedHttpOracle writes a fixed classpath resource. Serialize those writes
// inside one container as well as separating output generations. Containers have
// separate writable oracle layers and require no cross-container Java lock.
func observeJava(ctx context.Context, dir, result, log string) error {
	lock := filepath.Join(os.TempDir(), "servicedef-java-reference.lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		return fmt.Errorf("local Java reference is busy; retry in a fresh verifier container: %w", err)
	}
	defer os.Remove(lock)
	return javaCommand(ctx, "/oracle/pdp/classes:/oracle/pdp/lib/*:"+engineCP, "EmbeddedHttpOracle", []string{filepath.Join(dir, "http.json"), filepath.Join(dir, "policies.json"), result}, log)
}

func checkGrantNode(body map[string]any, right string, want grantControl) error {
	permissions, _ := body["permissions"].(map[string]any)
	permission, _ := permissions[right].(map[string]any)
	access, _ := permission["access"].(map[string]any)
	policy, _ := access["policy"].(map[string]any)
	id, idOK := policy["id"].(json.Number)
	version, versionOK := policy["version"].(json.Number)
	actualID, idErr := id.Int64()
	actualVersion, versionErr := version.Int64()
	if body["decision"] != "ALLOW" || access["decision"] != "ALLOW" || !idOK || !versionOK || idErr != nil || versionErr != nil || actualID != want.ID || actualVersion != want.Version {
		return fmt.Errorf("explicit grant must select policy %d/%d, got access=%v", want.ID, want.Version, access)
	}
	return nil
}

func verifyPublished(root string) error {
	// Serialize a current-output verification with new attempts. Explicit past
	// generations are immutable under this tool and remain separately readable.
	if _, err := os.Stat(filepath.Join(root, "STATUS.json")); err == nil {
		lock := filepath.Join(root, ".run-lock")
		if err = os.Mkdir(lock, 0700); err != nil {
			return fmt.Errorf("output is busy; cannot verify its current pointer: %w", err)
		}
		defer os.Remove(lock)
	}
	dir, err := acceptedDirectory(root)
	if err != nil {
		return err
	}
	if err = checkSums(dir); err != nil {
		return err
	}
	fmt.Printf("SERVICEDEF_VERIFY_SNAPSHOT %q\n", dir)
	if err = replay(dir); err != nil {
		return err
	}
	return checkSums(dir)
}

func readJSONFile(path string, target any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return decode(data, target)
}

func trimMessage(err error) string { return strings.TrimSpace(err.Error()) }
