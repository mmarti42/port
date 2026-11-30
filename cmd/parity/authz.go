package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policystore"
)

type wireSuite struct {
	ExpectedErrors                 map[string]string
	ExpectedDenials                []string
	EvalDenials                    map[string]evalExpectation
	FallbackSupported              bool
	DefaultServiceForType          bool
	Snapshot, Tags, ApacheExpected string
	AdditionalPolicies             []json.RawMessage
	Cases                          []json.RawMessage
}

type wireRequest struct {
	RequestID string
	Accesses  json.RawMessage
}
type wireObservation struct {
	Error    string
	Snapshot string
	Request  json.RawMessage
	Result   json.RawMessage
}

func compareAuthorization(manifest, oracle string, out io.Writer) error {
	return compareWireCases(manifest, oracle, out, false)
}

func compareWireCases(manifest, oracle string, out io.Writer, evalProfile bool) error {
	return compareProfiledWireCases(manifest, oracle, out, evalProfile, nil)
}

func compareProfiledWireCases(manifest, oracle string, out io.Writer, evalProfile bool, scripts wireScriptProfile) error {
	var suites []wireSuite
	if err := readJSON(manifest, &suites); err != nil {
		return err
	}
	var rows []wireObservation
	if err := readJSON(oracle, &rows); err != nil {
		return err
	}
	byRequest := map[[2]string]wireObservation{}
	for _, row := range rows {
		var req wireRequest
		if err := json.Unmarshal(row.Request, &req); err != nil {
			return err
		}
		key := [2]string{row.Snapshot, req.RequestID}
		if _, ok := byRequest[key]; ok || req.RequestID == "" || (len(row.Result) == 0) == (row.Error == "") {
			return fmt.Errorf("invalid Java authorization observation %v", key)
		}
		byRequest[key] = row
	}
	root := filepath.Dir(filepath.Dir(manifest))
	var count, restricted int
	used := map[[2]string]bool{}
	var failures []error
	for _, suite := range suites {
		if !evalProfile && len(suite.EvalDenials) > 0 {
			return errors.New("eval expectations are only valid in the separate eval profile")
		}
		if evalProfile && suite.ExpectedDenials == nil {
			return errors.New("eval profile requires explicit expected Apache decisions")
		}
		var apacheDenials int
		store, service, err := wireStore(root, suite)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", suite.Snapshot, err))
			continue
		}
		testCases := suite.Cases
		if suite.ApacheExpected != "" {
			var tests []struct{ Request json.RawMessage }
			if err := readJSON(filepath.Join(root, suite.ApacheExpected), &tests); err != nil {
				return err
			}
			for _, test := range tests {
				if len(test.Request) > 0 {
					testCases = append(testCases, test.Request)
				}
			}
		}
		for _, raw := range testCases {
			var test wireRequest
			if err := json.Unmarshal(raw, &test); err != nil {
				return err
			}
			key := [2]string{suite.Snapshot, test.RequestID}
			row, ok := byRequest[key]
			if !ok {
				return fmt.Errorf("missing Java authorization for %v", key)
			}
			delete(byRequest, key)
			if evalProfile {
				observed, input, err := comparisonJSON(row.Request, raw)
				if err != nil || !bytes.Equal(observed, input) {
					return fmt.Errorf("%s: Java request differs from the eval fixture", test.RequestID)
				}
				var result struct{ Decision string }
				if err := json.Unmarshal(row.Result, &result); err != nil {
					return err
				}
				decision := "ALLOW"
				if slices.Contains(suite.ExpectedDenials, test.RequestID) {
					decision = "DENY"
					apacheDenials++
				}
				if result.Decision != decision {
					return fmt.Errorf("%s: Apache decision %q, expected %q", test.RequestID, result.Decision, decision)
				}
			}
			want := row.Result
			label := "Java"
			projection, profileKey, err := scripts[suite.Snapshot].expectation(test.RequestID, raw)
			if err != nil {
				return err
			}
			if projection != nil {
				used[[2]string{suite.Snapshot, profileKey}] = true
				want, label = projection, "Go JavaScript restriction"
				restricted++
			}
			if profile, ok := suite.EvalDenials[test.RequestID]; ok {
				want, err = profile.checkReference(test.RequestID, row.Result)
				if err != nil {
					return err
				}
				delete(suite.EvalDenials, test.RequestID)
				restricted++
				label = "Go JavaScript restriction"
			}
			var got any
			if len(test.Accesses) > 0 {
				var request authz.MultiRequest
				if err = json.Unmarshal(row.Request, &request); err == nil {
					got, err = authz.AuthorizeMulti(store.View(), service, request)
				}
			} else {
				var request authz.Request
				if err = json.Unmarshal(row.Request, &request); err == nil {
					got, err = authz.Authorize(store.View(), service, request)
				}
			}
			if suite.ExpectedErrors[test.RequestID] != "" {
				if row.Error == "" || err == nil || err.Error() != row.Error {
					failures = append(failures, fmt.Errorf("%s: Java error %q, Go error %v", test.RequestID, row.Error, err))
				}
				count++
				continue
			}
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", test.RequestID, err))
				continue
			}
			actual, expected, err := comparisonJSON(got, want)
			if err != nil {
				return err
			}
			if !bytes.Equal(actual, expected) {
				failures = append(failures, fmt.Errorf("%s %s\n %s %s\n Go %s", suite.Snapshot, test.RequestID, label, expected, actual))
			}
			count++
		}
		if len(suite.EvalDenials) != 0 {
			return fmt.Errorf("%s: unused eval expectations %v", suite.Snapshot, slices.Sorted(maps.Keys(suite.EvalDenials)))
		}
		if evalProfile && apacheDenials != len(suite.ExpectedDenials) {
			return fmt.Errorf("%s: unused expected Apache denials", suite.Snapshot)
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if count == 0 || len(byRequest) > 0 {
		return fmt.Errorf("compared %d requests, %d unconsumed Java authorizations", count, len(byRequest))
	}
	for name, profile := range scripts {
		for _, keys := range [][]string{slices.Collect(maps.Keys(profile.Resources)), slices.Collect(maps.Keys(profile.Batches))} {
			for _, key := range keys {
				if !used[[2]string{name, key}] {
					return fmt.Errorf("unused JavaScript expectation: %s / %s", name, key)
				}
			}
		}
	}
	if evalProfile {
		if restricted == 0 || count == restricted {
			return errors.New("eval profile requires both product-specific denials and unchanged controls")
		}
		fmt.Fprintf(out, "JavaScript restriction: %d exact Go denials with policy ID/version and reason, %d unchanged Apache controls\n", restricted, count-restricted)
	} else if restricted > 0 {
		fmt.Fprintf(out, "Embedded authorization: %d exact Java responses, %d exact JavaScript denials\n", count-restricted, restricted)
	} else {
		fmt.Fprintf(out, "%d/%d Java and Go embedded authorization responses match\n", count, count)
	}
	return nil
}

func comparisonJSON(actual any, expected json.RawMessage) ([]byte, []byte, error) {
	serialized, err := json.Marshal(actual)
	if err != nil {
		return nil, nil, err
	}
	canonical := func(raw []byte) ([]byte, error) {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	}
	goJSON, err := canonical(serialized)
	if err != nil {
		return nil, nil, err
	}
	javaJSON, err := canonical(expected)
	return goJSON, javaJSON, err
}

func wireStore(root string, suite wireSuite) (*policystore.Store, string, error) {
	data, err := os.ReadFile(filepath.Join(root, suite.Snapshot))
	if err != nil {
		return nil, "", err
	}
	var doc struct {
		ServiceName string            `json:"serviceName"`
		ServiceDef  model.ServiceDef  `json:"serviceDef"`
		Policies    []json.RawMessage `json:"policies"`
		ServiceTags json.RawMessage   `json:"serviceTags"`
	}
	if err = json.Unmarshal(data, &doc); err != nil {
		return nil, "", err
	}
	var original map[string]json.RawMessage
	if err = json.Unmarshal(data, &original); err != nil {
		return nil, "", err
	}
	if doc.ServiceDef.Name == "hive" {
		// The public Store serves Greenplum. Project only the Hive hierarchy
		// exercised by the release requests onto identical Greenplum resource
		// matchers; the Java oracle always evaluates the full original service.
		def := doc.ServiceDef
		def.Name = "greenplum"
		def.Resources = slices.DeleteFunc(slices.Clone(def.Resources), func(r model.ResourceDef) bool { return r.Name != "table" && r.Name != "database" && r.Name != "column" })
		original["serviceDef"], err = json.Marshal(def)
		if err != nil {
			return nil, "", err
		}
		var tag struct {
			ServiceName string           `json:"serviceName"`
			ServiceDef  model.ServiceDef `json:"serviceDef"`
			Policies    []model.Policy   `json:"policies"`
		}
		if err = json.Unmarshal(original["tagPolicies"], &tag); err != nil {
			return nil, "", err
		}
		tag.ServiceDef, err = policyengine.NormalizeTagServiceDef(tag.ServiceDef, "hive")
		if err != nil {
			return nil, "", err
		}
		var selected []model.Policy
		for _, p := range tag.Policies {
			if normalized, ok := policyengine.NormalizeTagPolicy(p, "hive"); ok {
				selected = append(selected, normalized)
			}
		}
		tag.Policies = selected
		original["tagPolicies"], err = json.Marshal(tag)
		if err != nil {
			return nil, "", err
		}
	}
	if len(suite.AdditionalPolicies) > 0 {
		original["policies"], err = json.Marshal(append(doc.Policies, suite.AdditionalPolicies...))
		if err != nil {
			return nil, "", err
		}
	}
	data, err = json.Marshal(original)
	if err != nil {
		return nil, "", err
	}
	tags := doc.ServiceTags
	if suite.Tags != "" {
		tags, err = os.ReadFile(filepath.Join(root, suite.Tags))
		if err != nil {
			return nil, "", err
		}
	}
	store, err := policystore.NewWithOptions(doc.ServiceName, policystore.Options{FallbackSupported: suite.FallbackSupported, DefaultServiceForType: suite.DefaultServiceForType})
	if err != nil {
		return nil, "", err
	}
	roles, err := json.Marshal(model.RangerRoles{ServiceName: doc.ServiceName})
	if err != nil {
		return nil, "", err
	}
	err = store.InstallDocuments(policystore.Documents{Policies: data, Roles: roles, Tags: tags})
	return store, doc.ServiceName, err
}
