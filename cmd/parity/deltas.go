package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/snapshot"
)

type deltaStage struct {
	Tests            []scenario
	UpdatedPolicies  *struct{ PolicyDeltas json.RawMessage }
	UpdatedTestsInfo *deltaStage
}

func comparePolicyDeltas(path string, oracle map[key]observation, w io.Writer) (int, int, error) {
	var input struct {
		ServiceName          string
		ServiceDef, Policies json.RawMessage
		TestsInfo            *deltaStage
		Tests, UpdatedTests  []scenario
		UpdatedPolicies      *struct{ PolicyDeltas json.RawMessage }
	}
	if err := readJSON(path, &input); err != nil {
		return 0, 0, err
	}
	if input.TestsInfo == nil {
		if len(input.Tests) == 0 || len(input.UpdatedTests) == 0 || input.UpdatedPolicies == nil {
			return 0, 0, fmt.Errorf("%s: no incremental stages", path)
		}
		var kind struct{ Name string }
		if err := json.Unmarshal(input.ServiceDef, &kind); err != nil {
			return 0, 0, err
		}
		if kind.Name == "greenplum" {
			return compareGreenplumUpdate(path, oracle, w, input.Tests, input.UpdatedTests)
		}
		input.TestsInfo = &deltaStage{Tests: input.Tests, UpdatedPolicies: input.UpdatedPolicies, UpdatedTestsInfo: &deltaStage{Tests: input.UpdatedTests}}
	}
	version := 100
	header := map[string]any{"serviceName": input.ServiceName, "serviceDef": input.ServiceDef, "policyVersion": version, "policies": input.Policies}
	full, err := json.Marshal(header)
	if err != nil {
		return 0, 0, err
	}
	bundle, err := snapshot.Parse(full)
	if err != nil {
		return 0, 0, err
	}
	count, diffs := 0, 0
	for stage := input.TestsInfo; stage != nil; stage = stage.UpdatedTestsInfo {
		policies := make([]model.Policy, len(bundle.Policies))
		for i, p := range bundle.Policies {
			policies[i] = p.Policy
		}
		def := bundle.ServiceDef.ServiceDef
		if filepath.Base(path) == "test_policyengine_hdfs_incremental_update_for_wildcard_evaluators.json" {
			// The stock definition declares the geolocation provider. These
			// three requests have no IP and neither of the two policies has conditions.
			def.ContextEnrichers = nil
		}
		engine, err := policyengine.New(def, policies, nil, nil)
		if err != nil {
			return count, diffs, err
		}
		n, failures, err := compareStage(path, count, stage.Tests, engine.Evaluate, oracle, w)
		count += n
		diffs += failures
		if err != nil {
			return count, diffs, err
		}
		if stage.UpdatedPolicies != nil {
			version++
			delete(header, "policies")
			header["policyVersion"] = version
			header["policyDeltas"] = stage.UpdatedPolicies.PolicyDeltas
			delta, err := json.Marshal(header)
			if err != nil {
				return count, diffs, err
			}
			full, err := snapshot.ApplyPolicyDelta(bundle, delta)
			if err != nil {
				return count, diffs, fmt.Errorf("delta to version %d: %w", version, err)
			}
			bundle, err = snapshot.Parse(full)
			if err != nil {
				return count, diffs, err
			}
		}
	}
	return count, diffs, nil
}

func compareGreenplumUpdate(path string, oracle map[key]observation, w io.Writer, before, after []scenario) (int, int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	var doc struct {
		ServiceName             string
		PolicyVersion           int64
		ServiceDef, ServiceTags json.RawMessage
		UpdatedPolicies         map[string]json.RawMessage
		ReloadedAuditMode       *string
		ReloadedTests           []scenario
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, 0, err
	}
	store, err := policystore.New(doc.ServiceName)
	if err != nil {
		return 0, 0, err
	}
	if err := store.InstallDocuments(policystore.Documents{Policies: raw, Tags: doc.ServiceTags}); err != nil {
		return 0, 0, err
	}
	count, diffs, err := compareStage(path, 0, before, store.Evaluate, oracle, w)
	if err != nil {
		return count, diffs, err
	}
	doc.UpdatedPolicies["serviceName"], err = json.Marshal(doc.ServiceName)
	if err != nil {
		return count, diffs, err
	}
	doc.UpdatedPolicies["policyVersion"], err = json.Marshal(doc.PolicyVersion + 1)
	if err != nil {
		return count, diffs, err
	}
	doc.UpdatedPolicies["serviceDef"] = doc.ServiceDef
	update, err := json.Marshal(doc.UpdatedPolicies)
	if err != nil {
		return count, diffs, err
	}
	if err := store.InstallUpdate(store.View(), policystore.Documents{Policies: update}); err != nil {
		return count, diffs, err
	}
	n, more, err := compareStage(path, count, after, store.Evaluate, oracle, w)
	count, diffs = count+n, diffs+more
	if err != nil || doc.ReloadedAuditMode == nil {
		return count, diffs, err
	}
	// Reload the original policy list under a later version. Its full
	// download controls auditMode independently of the previous generation.
	var full map[string]json.RawMessage
	if err := json.Unmarshal(raw, &full); err != nil {
		return count, diffs, err
	}
	full["auditMode"], _ = json.Marshal(*doc.ReloadedAuditMode)
	full["policyVersion"], _ = json.Marshal(doc.PolicyVersion + 2)
	reload, err := json.Marshal(full)
	if err != nil {
		return count, diffs, err
	}
	if err := store.InstallDocuments(policystore.Documents{Policies: reload}); err != nil {
		return count, diffs, err
	}
	n, more, err = compareStage(path, count, doc.ReloadedTests, store.Evaluate, oracle, w)
	return count + n, diffs + more, err
}

func compareStage(path string, offset int, tests []scenario, evaluate func(model.AccessRequest) (model.AccessResult, error), oracle map[key]observation, w io.Writer) (int, int, error) {
	diffs := 0
	for i, test := range tests {
		k := key{filepath.Base(path), test.Name, 0, offset + i}
		ref, ok := oracle[k]
		if !ok || test.Result == nil {
			return i, diffs, fmt.Errorf("missing decision for %v", k)
		}
		answer, err := evaluate(test.Request)
		if err != nil {
			return i, diffs, err
		}
		n, err := compareResult(w, k, *test.Result, ref, model.TransformResult{AccessResult: answer})
		if err != nil {
			return i, diffs, err
		}
		diffs += n
		delete(oracle, k)
	}
	return len(tests), diffs, nil
}
