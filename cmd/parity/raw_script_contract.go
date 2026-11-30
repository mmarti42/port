package main

import (
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/mmarti42/port/internal/model"
)

//go:embed raw_script_contract.json
var rawScriptContract []byte

// Each case is pinned to its source fixture, ordinal, name and kind. Duplicate
// names occur in Apache's fixtures. Ordinary comparisons keep their Java oracle.
func applyRawScriptContract(rows map[key]observation) (int, error) {
	var suites map[string][]struct {
		Kind     int
		PolicyID int64
		Version  *int64
		Audited  bool
		Cases    map[int]string
	}
	if err := json.Unmarshal(rawScriptContract, &suites); err != nil {
		return 0, err
	}
	active := make(map[string]bool)
	for k := range rows {
		active[k.Suite] = true
	}
	count := 0
	for suite, policies := range suites {
		if !active[suite] {
			continue
		}
		for _, policy := range policies {
			for index, name := range policy.Cases {
				k := key{suite, name, policy.Kind, index}
				row, ok := rows[k]
				if !ok || row.productDenial != nil {
					return 0, fmt.Errorf("missing or duplicate JavaScript contract case %v", k)
				}
				row.productDenial = &model.AccessResult{IsAccessDetermined: true, IsAudited: policy.Audited,
					PolicyID: policy.PolicyID, PolicyVersion: policy.Version, Reason: "JavaScript execution is disabled"}
				rows[k] = row
				count++
			}
		}
	}
	return count, nil
}
