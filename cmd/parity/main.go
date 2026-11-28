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
)

type scenario struct {
	Name             string                       `json:"name"`
	EmptyServiceTags bool                         `json:"emptyServiceTags"`
	Request          model.AccessRequest          `json:"request"`
	UserAttributes   map[string]map[string]string `json:"userAttributes"`
	GroupAttributes  map[string]map[string]string `json:"groupAttributes"`
	Result           *expected                    `json:"result"`
	DataMaskResult   *expected                    `json:"dataMaskResult"`
	RowFilterResult  *expected                    `json:"rowFilterResult"`
}

type expected struct {
	Determined     *bool              `json:"isAccessDetermined"`
	Allowed        *bool              `json:"isAllowed"`
	Audited        *bool              `json:"isAudited"`
	PolicyID       *int64             `json:"policyId"`
	PolicyVersion  json.RawMessage    `json:"policyVersion"`
	AdditionalInfo map[string]*string `json:"additionalInfo"`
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

type key struct {
	Suite, Name string
	Kind        int
	Index       int
}

type oracleRow struct {
	Suite          string          `json:"suite"`
	Name           string          `json:"name"`
	Index          int             `json:"caseIndex"`
	Determined     *bool           `json:"determined"`
	Allowed        *bool           `json:"allowed"`
	Audited        *bool           `json:"audited"`
	PolicyID       *int64          `json:"policyId"`
	PolicyVersion  json.RawMessage `json:"policyVersion"`
	Kind           int             `json:"policyType"`
	MaskType       json.RawMessage `json:"maskType"`
	MaskCondition  json.RawMessage `json:"maskCondition"`
	MaskValue      json.RawMessage `json:"maskValue"`
	FilterExpr     json.RawMessage `json:"filterExpr"`
	AdditionalInfo json.RawMessage `json:"additionalInfo"`
	MaskEnabled    *bool           `json:"maskEnabled"`
	FilterEnabled  *bool           `json:"rowFilterEnabled"`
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

func loadOracle(path string) (map[key]observation, error) {
	var rows []oracleRow
	if err := readJSON(path, &rows); err != nil {
		return nil, err
	}
	out := make(map[key]observation, len(rows))
	for _, row := range rows {
		k := key{row.Suite, row.Name, row.Kind, row.Index}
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
		result := observation{}
		result.AccessResult = model.AccessResult{IsAccessDetermined: *row.Determined, IsAllowed: *row.Allowed, IsAudited: *row.Audited, PolicyID: *row.PolicyID, PolicyVersion: version}
		if row.Kind != 0 {
			if err := result.readTransform(row); err != nil {
				return nil, fmt.Errorf("%v: %w", k, err)
			}
		}
		out[k] = result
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

func nullable[T any](version *T) any {
	if version == nil {
		return nil
	}
	return *version
}

func compareFixture(path string, oracle map[key]observation, w io.Writer) (int, int, error) {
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
	for index, test := range input.Tests {
		if test.Result == nil && test.DataMaskResult == nil && test.RowFilterResult == nil {
			return count, diffs, fmt.Errorf("fixture %s / %s has no policy assertions", path, test.Name)
		}
		for kind, wanted := range []*expected{test.Result, test.DataMaskResult, test.RowFilterResult} {
			if wanted == nil {
				continue
			}
			k := key{filepath.Base(path), test.Name, kind, index}
			ref, ok := oracle[k]
			if !ok {
				return count, diffs, fmt.Errorf("no unique Java observation for %v", k)
			}
			delete(oracle, k)
			if kind == 0 && (wanted.Allowed == nil || wanted.Audited == nil) {
				return count, diffs, fmt.Errorf("incomplete ACCESS expectation for %v", k)
			}
			result, err := evaluate(test, kind)
			if err != nil {
				return count, diffs, fmt.Errorf("%v: %w", k, err)
			}
			n, err := compareResult(w, k, *wanted, ref, result)
			if err != nil {
				return count, diffs, err
			}
			diffs += n
			count++
		}
	}
	return count, diffs, nil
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
	var failures []error
	for _, path := range paths {
		n, d, err := compareFixture(path, results, w)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		total += n
		diffs += d
		fmt.Fprintf(w, "%s: %d cases, %d differences\n", filepath.Base(path), n, d)
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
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
	aclFixture := flag.String("acl-fixture", "", "manifest of raw ACL and embedded permission scenarios")
	aclOracle := flag.String("acl-oracle", "/results/java-acls.json", "raw ACL and permission responses from Ranger")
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
	if *aclFixture != "" {
		if err := compareACLs(*aclFixture, *aclOracle, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
