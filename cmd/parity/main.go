// Command parity compares a native Go policy decision with an independently run Java oracle.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policystore"
)

type scenario struct {
	Name             string              `json:"name"`
	EmptyServiceTags bool                `json:"emptyServiceTags"`
	Request          model.AccessRequest `json:"request"`
	Result           struct {
		Allowed *bool `json:"isAllowed"`
		Audited *bool `json:"isAudited"`
	} `json:"result"`
}

type suite struct {
	ServiceName string              `json:"serviceName"`
	ServiceTags json.RawMessage     `json:"serviceTags"`
	ServiceDef  model.ServiceDef    `json:"serviceDef"`
	Policies    []model.Policy      `json:"policies"`
	UserRoles   map[string][]string `json:"userRoles"`
	GroupRoles  map[string][]string `json:"groupRoles"`
	Tests       []scenario          `json:"tests"`
}

type key struct{ Suite, Name string }

type oracleRow struct {
	Suite         string          `json:"suite"`
	Name          string          `json:"name"`
	Determined    *bool           `json:"determined"`
	Allowed       *bool           `json:"allowed"`
	Audited       *bool           `json:"audited"`
	PolicyID      *int64          `json:"policyId"`
	PolicyVersion json.RawMessage `json:"policyVersion"`
}

func readJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, value); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func loadOracle(path string) (map[key]model.AccessResult, error) {
	var rows []oracleRow
	if err := readJSON(path, &rows); err != nil {
		return nil, err
	}
	out := make(map[key]model.AccessResult, len(rows))
	for _, row := range rows {
		k := key{row.Suite, row.Name}
		if k.Suite == "" || k.Name == "" || row.Determined == nil || row.Allowed == nil || row.Audited == nil || row.PolicyID == nil || row.PolicyVersion == nil {
			return nil, fmt.Errorf("incomplete Java observation in %v", k)
		}
		if _, exists := out[k]; exists {
			return nil, fmt.Errorf("duplicate Java observation: %v", k)
		}
		var version *int64
		if err := json.Unmarshal(row.PolicyVersion, &version); err != nil {
			return nil, fmt.Errorf("%v policyVersion: %w", k, err)
		}
		out[k] = model.AccessResult{IsAccessDetermined: *row.Determined, IsAllowed: *row.Allowed, IsAudited: *row.Audited, PolicyID: *row.PolicyID, PolicyVersion: version}
	}
	return out, nil
}

func checkField(w io.Writer, k key, field string, expected, actual any) int {
	if expected == actual {
		return 0
	}
	fmt.Fprintf(w, "%s / %s: %s: expected %v, got %v\n", k.Suite, k.Name, field, expected, actual)
	return 1
}

func versionValue(version *int64) any {
	if version == nil {
		return nil
	}
	return *version
}

func compareFixture(path string, oracle map[key]model.AccessResult, w io.Writer) (int, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	var input suite
	if err := json.Unmarshal(data, &input); err != nil {
		return 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	if len(input.Tests) == 0 || input.ServiceDef.Name == "" {
		return 0, 0, fmt.Errorf("%s: missing service definition or scenarios", path)
	}
	evaluate, err := fixtureEvaluator(data, input)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	count, diffs := 0, 0
	for _, test := range input.Tests {
		k := key{filepath.Base(path), test.Name}
		ref, ok := oracle[k]
		if !ok {
			return count, diffs, fmt.Errorf("no unique Java observation for %v", k)
		}
		delete(oracle, k)
		if test.Result.Allowed == nil || test.Result.Audited == nil {
			return count, diffs, fmt.Errorf("incomplete Apache expectation for %v", k)
		}
		result, err := evaluate(test)
		if err != nil {
			return count, diffs, fmt.Errorf("%v: %w", k, err)
		}
		diffs += checkField(w, k, "fixture/Java allowed", *test.Result.Allowed, ref.IsAllowed)
		diffs += checkField(w, k, "fixture/Java audited", *test.Result.Audited, ref.IsAudited)
		// Apache's TestPolicyEngine ACCESS assertions exercise allowed and audited.
		// The real Java observation is authoritative for IDs and determined.
		diffs += checkField(w, k, "determined", ref.IsAccessDetermined, result.IsAccessDetermined)
		diffs += checkField(w, k, "allowed", ref.IsAllowed, result.IsAllowed)
		diffs += checkField(w, k, "audited", ref.IsAudited, result.IsAudited)
		diffs += checkField(w, k, "policyId", ref.PolicyID, result.PolicyID)
		diffs += checkField(w, k, "policyVersion", versionValue(ref.PolicyVersion), versionValue(result.PolicyVersion))
		count++
	}
	return count, diffs, nil
}

func fixtureEvaluator(document []byte, input suite) (func(scenario) (model.AccessResult, error), error) {
	if input.ServiceTags == nil {
		engine, err := policyengine.New(input.ServiceDef, input.Policies, input.UserRoles, input.GroupRoles)
		if err != nil {
			return nil, err
		}
		return func(test scenario) (model.AccessResult, error) { return engine.Evaluate(test.Request) }, nil
	}
	// The Greenplum fixture contains real ServicePolicies and ServiceTags wire
	// documents. Drive the same installation and enrichment path as check-access.
	emptyTags, err := json.Marshal(struct {
		ServiceName string `json:"serviceName"`
	}{input.ServiceName})
	if err != nil {
		return nil, err
	}
	var stores [2]*policystore.Store
	for i, tags := range []json.RawMessage{input.ServiceTags, emptyTags} {
		store, err := policystore.New(input.ServiceName)
		if err != nil {
			return nil, err
		}
		if err := store.InstallDocuments(policystore.Documents{Policies: document, Tags: tags}); err != nil {
			return nil, err
		}
		stores[i] = store
	}
	return func(test scenario) (model.AccessResult, error) {
		if test.EmptyServiceTags {
			return stores[1].Evaluate(test.Request)
		}
		return stores[0].Evaluate(test.Request)
	}, nil
}

func run(oraclePath string, paths []string, w io.Writer) error {
	if len(paths) == 0 {
		return errors.New("specify at least one Apache fixture")
	}
	results, err := loadOracle(oraclePath)
	if err != nil {
		return err
	}
	total, diffs := 0, 0
	for _, path := range paths {
		n, d, err := compareFixture(path, results, w)
		if err != nil {
			return err
		}
		total += n
		diffs += d
		fmt.Fprintf(w, "%s: %d cases, %d differences\n", filepath.Base(path), n, d)
	}
	if len(results) != 0 {
		return fmt.Errorf("Java returned %d extra observations", len(results))
	}
	if diffs != 0 {
		return fmt.Errorf("%d differences in %d cases", diffs, total)
	}
	fmt.Fprintf(w, "%d/%d Java and Go decisions match\n", total, total)
	return nil
}

func main() {
	oraclePath := flag.String("oracle", "/results/java.json", "JSON observations from the pinned Java engine")
	tagFixture := flag.String("tag-fixture", "", "Apache TestTagEnricher fixture")
	tagOracle := flag.String("tag-oracle", "/results/java-tags.json", "tag assignments observed by the Java oracle")
	flag.Parse()
	if err := run(*oraclePath, flag.Args(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *tagFixture != "" {
		if err := compareTagMatches(*tagFixture, *tagOracle, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
