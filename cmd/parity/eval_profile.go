package main

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/mmarti42/port/internal/authz"
)

// evalExpectation applies only to the isolated single-permission product
// profile. It pins both the upstream result and the exact native denial.
type evalExpectation struct {
	ApacheDecision string
	ApachePolicy   authz.PolicyInfo
	GoPolicy       authz.PolicyInfo
}

func (p evalExpectation) checkReference(id string, java json.RawMessage) (json.RawMessage, error) {
	const reason = "JavaScript execution is disabled"
	response := func(decision string, policy authz.PolicyInfo, blocked bool) map[string]any {
		access := map[string]any{"decision": decision, "policy": policy}
		result := map[string]any{
			"requestId":   id,
			"decision":    decision,
			"permissions": map[string]any{"select": map[string]any{"permission": "select", "access": access}},
		}
		if blocked {
			result["reason"] = reason
			access["reason"] = reason
		}
		return result
	}
	if (p.ApacheDecision != "ALLOW" && p.ApacheDecision != "DENY") || p.GoPolicy.ID <= 0 {
		return nil, fmt.Errorf("%s: incomplete eval expectation", id)
	}
	want, actual, err := comparisonJSON(response(p.ApacheDecision, p.ApachePolicy, false), java)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(want, actual) {
		return nil, fmt.Errorf("%s: original Ranger response changed\n expected %s\n Java %s", id, want, actual)
	}
	return json.Marshal(response("DENY", p.GoPolicy, true))
}
