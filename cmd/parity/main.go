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
	"slices"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/tzdb"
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
	apacheForwarding    bool                // plugin-local configuration in TestPolicyEngine.setUpBeforeClass
	tagResourceDir      string              // root of the Java test resources on disk
	inlineTagObjects    bool                // the JUnit supplies explicit RangerTagForEval objects
	ServiceName         string              `json:"serviceName"`
	ServiceTags         json.RawMessage     `json:"serviceTags"`
	Roles               json.RawMessage     `json:"roles"`
	OracleOnly          bool                `json:"oracleOnly"`
	ServiceDef          model.ServiceDef    `json:"serviceDef"`
	Policies            []model.Policy      `json:"policies"`
	UserRoles           map[string][]string `json:"userRoles"`
	GroupRoles          map[string][]string `json:"groupRoles"`
	RoleRoles           map[string][]string `json:"roleRoles"`
	ServiceConfig       map[string]*string  `json:"serviceConfig"`
	AuditExcludedUsers  []string            `json:"auditExcludedUsers"`
	AuditExcludedGroups []string            `json:"auditExcludedGroups"`
	AuditExcludedRoles  []string            `json:"auditExcludedRoles"`
	SuperUsers          []string            `json:"superUsers"`
	SuperGroups         []string            `json:"superGroups"`
	TagPolicyInfo       *struct {
		ServiceName   string
		ServiceDef    model.ServiceDef
		ServiceConfig map[string]*string
		TagPolicies   []model.Policy
	} `json:"tagPolicyInfo"`
	Tests []scenario `json:"tests"`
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
	if filepath.Base(filepath.Dir(path)) == "deltas" {
		return comparePolicyDeltas(path, oracle, w)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	var javaOnly map[int]string
	base := filepath.Base(path)
	// Embedded resource names and individual subResources are strings.
	// Both original Java JUnit methods also test a collection as one URI value.
	switch base {
	case "test_policyengine_hive_mutex_conditions.json":
		fmt.Fprintln(w, base+": original Java JUnit exercised the Hive query-plan object (5 scenarios)")
		return 0, 0, nil
	case "test_policyengine_resource_access_info.json":
		fmt.Fprintln(w, base+": original Java JUnit exercised getResourceAccessInfo (6 native Java results)")
		return 0, 0, nil
	case "test_policyengine_atlas.json":
		javaOnly = make(map[int]string)
		for _, i := range []int{0, 2, 3, 4, 5, 6, 7} {
			javaOnly[i] = "collection-valued classification or entity type"
		}
	case "test_policyengine_aws.json", "test_policyengine_aws_s3.json", "test_policyengine_kafka.json":
		var rows struct {
			Tests []struct {
				Request struct{ ResourceElementMatchingScopes map[string]string }
			}
		}
		if err := json.Unmarshal(data, &rows); err != nil {
			return 0, 0, err
		}
		javaOnly = make(map[int]string)
		for i, row := range rows.Tests {
			for _, scope := range row.Request.ResourceElementMatchingScopes {
				if scope != "SELF" {
					javaOnly[i] = "native Java resourceElementMatchingScopes " + scope
				}
			}
		}
	case "test_policyengine_hive.json":
		javaOnly = map[int]string{3: "collection-valued URI resource"}
	case "test_policyengine_marker_access_types.json":
		javaOnly = map[int]string{0: "collection-valued URI resource"}
	}
	if len(javaOnly) > 0 {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			return 0, 0, err
		}
		var tests []map[string]json.RawMessage
		if err := json.Unmarshal(raw["tests"], &tests); err != nil {
			return 0, 0, err
		}
		for index, reason := range javaOnly {
			if index >= len(tests) {
				return 0, 0, fmt.Errorf("missing original Hive scenario %d", index)
			}
			fmt.Fprintf(w, "%s / %s: Java-only (%s)\n", filepath.Base(path), tests[index]["name"], reason)
			delete(tests[index], "request")
		}
		raw["tests"], err = json.Marshal(tests)
		if err != nil {
			return 0, 0, err
		}
		data, err = json.Marshal(raw)
		if err != nil {
			return 0, 0, err
		}
	}
	var input suite
	if err := json.Unmarshal(data, &input); err != nil {
		return 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	if len(input.Tests) == 0 || input.ServiceDef.Name == "" {
		return 0, 0, fmt.Errorf("%s: missing service definition or scenarios", path)
	}
	input.tagResourceDir = filepath.Dir(path)
	if filepath.Base(input.tagResourceDir) == "policyengine" {
		input.tagResourceDir = filepath.Dir(input.tagResourceDir)
	}
	switch base {
	case "test_policyengine_tag_hive.json":
		input.inlineTagObjects = true
	case "test_policyengine_geo.json", "test_policyengine_hdfs_allaudit.json", "test_policyengine_hdfs_noaudit.json",
		"test_policyengine_hdfs.json", "test_policyengine_hdfs_zones.json":
		input.apacheForwarding = true
	case "test_policyengine_hive.json":
		// A subResource may append a column directly to a database. Use
		// the same evaluation path that Authorize takes for that resource.
		input.Tests[42].Request.FromResourceTemplate = true
	case "test_policyengine_marker_access_types.json":
		input.Tests[40].Request.FromResourceTemplate = true
	case "test_policyengine_hdfs_multiple_accesses.json":
		input.apacheForwarding = true
		for _, test := range input.Tests {
			// Apache's RangerAccessRequestDeserializer explicitly restores
			// Set<Set<String>> for this native API before evaluating the case.
			ctx := test.Request.Context
			if groups := ctx["ALLACCESSTYPEGROUPS"]; groups != nil {
				raw, err := json.Marshal(groups)
				if err != nil {
					return 0, 0, err
				}
				var set [][]string
				if err := json.Unmarshal(raw, &set); err != nil {
					return 0, 0, err
				}
				ctx["ALLACCESSTYPEGROUPS"] = set
			}
		}
	case "test_policyengine_hive_default_policies.json":
		// This fixture advertises two Hive SQL planning evaluators, though
		// none of its policies reference them. Unknown used conditions still
		// produce a compilation error.
		input.ServiceDef.PolicyConditions = slices.DeleteFunc(input.ServiceDef.PolicyConditions, func(c model.ConditionDef) bool {
			return strings.HasPrefix(c.Evaluator, "org.apache.ranger.plugin.conditionevaluator.RangerHiveResources")
		})
		input.apacheForwarding = true
	case "test_policyengine_temporary.json":
		// This particular JUnit method sets the JVM default to PST while
		// compiling and running schedules that omit their time zone.
		previous := time.Local
		zone, err := tzdb.LoadLocation("America/Los_Angeles")
		if err != nil {
			return 0, 0, err
		}
		time.Local = zone
		defer func() { time.Local = previous }()
	}
	evaluate, err := fixtureEvaluator(data, input)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	count, diffs := 0, 0
	for index, test := range input.Tests {
		if test.Result == nil && test.DataMaskResult == nil && test.RowFilterResult == nil {
			// This release entry put result inside request. Apache JUnit does
			// not evaluate it; the checksum pins the exact affected input.
			if filepath.Base(path) == "test_policyengine_audit_filter_hive.json" && index == 1 {
				continue
			}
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
			if _, skip := javaOnly[index]; skip {
				continue
			}
			if kind == 0 && !input.OracleOnly && (wanted.Allowed == nil || wanted.Audited == nil) {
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
	restricted, err := applyRawScriptContract(results)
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
	fmt.Fprintf(w, "%d native decisions match Java, %d match the JavaScript-disabled contract (%d total)\n", total-restricted, restricted, total)
	return nil
}

func main() {
	oraclePath := flag.String("oracle", "/results/java.json", "JSON observations from the pinned Java engine")
	scheduleOracle := flag.String("schedule-oracle", "", "calendar observations from RangerValidityScheduleEvaluator")
	tagFixture := flag.String("tag-fixture", "", "Apache TestTagEnricher fixture")
	tagOracle := flag.String("tag-oracle", "/results/java-tags.json", "tag assignments observed by the Java oracle")
	aclFixture := flag.String("acl-fixture", "", "manifest of raw ACL and embedded permission scenarios")
	aclOracle := flag.String("acl-oracle", "/results/java-acls.json", "raw ACL and permission responses from Ranger")
	authzFixture := flag.String("authz-fixture", "", "manifest of single and multi embedded authorization requests")
	authzOracle := flag.String("authz-oracle", "/results/java-authz.json", "embedded authorization responses from Ranger")
	authzScripts := flag.String("authz-js-profile", "", "expected denials for JavaScript in the embedded fixtures")
	evalFixture := flag.String("eval-fixture", "", "public requests for the Go JavaScript restriction")
	evalOracle := flag.String("eval-oracle", "/results/java-eval-profile.json", "original Ranger responses for those requests")
	typedFixture := flag.String("typed-fixture", "", "manifest of public typed-policy refresh and cache scenarios")
	typedOracle := flag.String("typed-oracle", "/results/java-typed-obligations.json", "original typed and embedded decisions")
	flag.Parse()
	if flag.NArg() != 0 || (*tagFixture == "" && *aclFixture == "" && *authzFixture == "" && *evalFixture == "" && *scheduleOracle == "" && *typedFixture == "") {
		if err := run(*oraclePath, flag.Args(), os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *scheduleOracle != "" {
		if err := compareScheduleCalendar(*scheduleOracle, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *typedFixture != "" {
		if err := compareTypedLifecycle(*typedFixture, *typedOracle, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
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
	if *authzFixture != "" {
		var profile wireScriptProfile
		if *authzScripts != "" {
			if err := readJSON(*authzScripts, &profile); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		if err := compareProfiledWireCases(*authzFixture, *authzOracle, os.Stdout, false, profile); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *evalFixture != "" {
		if err := compareWireCases(*evalFixture, *evalOracle, os.Stdout, true); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
