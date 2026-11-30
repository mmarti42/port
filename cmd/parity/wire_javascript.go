package main

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/mmarti42/port/internal/authz"
)

// These expectations describe the scope of the pinned fixture inputs. They
// are selected before evaluation and never look at the native decision.
type wireScriptSuite struct {
	Resources map[string]authz.PolicyInfo
	Batches   map[string]json.RawMessage
}
type wireScriptProfile map[string]wireScriptSuite

func (s wireScriptSuite) expectation(id string, request json.RawMessage) (json.RawMessage, string, error) {
	if response, ok := s.Batches[id]; ok {
		return response, id, nil
	}
	if len(s.Resources) == 0 {
		return nil, "", nil
	}
	var req struct {
		Access struct {
			Resource    struct{ Name string }
			Permissions []string
		}
	}
	if err := json.Unmarshal(request, &req); err != nil {
		return nil, "", err
	}
	name := req.Access.Resource.Name
	policy, ok := s.Resources[name]
	if !ok {
		return nil, "", nil
	}
	if policy.ID == 0 || !slices.Equal(req.Access.Permissions, []string{"select"}) {
		return nil, "", fmt.Errorf("incomplete JavaScript profile for %q (%s)", id, name)
	}
	reason := "JavaScript execution is disabled"
	access := authz.AccessResult{Decision: "DENY", Policy: policy, Reason: reason}
	response, err := json.Marshal(authz.Result{RequestID: id, Decision: "DENY", Reason: reason,
		Permissions: map[string]authz.PermissionResult{"select": {Permission: "select", ResultInfo: authz.ResultInfo{Access: access}}}})
	return response, name, err
}
