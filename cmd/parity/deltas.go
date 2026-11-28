package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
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
	}
	if err := readJSON(path, &input); err != nil {
		return 0, 0, err
	}
	if input.TestsInfo == nil {
		return 0, 0, fmt.Errorf("%s: no incremental stages", path)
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
		engine, err := policyengine.New(bundle.ServiceDef.ServiceDef, policies, nil, nil)
		if err != nil {
			return count, diffs, err
		}
		for _, test := range stage.Tests {
			k := key{filepath.Base(path), test.Name, 0, count}
			ref, ok := oracle[k]
			if !ok || test.Result == nil {
				return count, diffs, fmt.Errorf("missing decision for %v", k)
			}
			answer, err := engine.Evaluate(test.Request)
			if err != nil {
				return count, diffs, err
			}
			n, err := compareResult(w, k, *test.Result, ref, model.TransformResult{AccessResult: answer})
			if err != nil {
				return count, diffs, err
			}
			diffs += n
			count++
			delete(oracle, k)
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
