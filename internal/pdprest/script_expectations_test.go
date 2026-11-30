package pdprest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

// The Rhino fixtures use one SELECT probe per literal database. Derive the
// expected product response from that input, independently of the PDP result.
// Keep the complete Java response for validation errors and ordinary controls.
type fixtureReply struct {
	Status      int
	ContentType string
	JSON        json.RawMessage
}

type fixtureProbe struct {
	policy map[string]any
	users  []string
	roles  []string
	public bool
}

type scriptProbes map[string]fixtureProbe

func fixtureScriptProbes(t *testing.T, data, roleData []byte) scriptProbes {
	t.Helper()
	var doc struct {
		Policies   []model.Policy
		ServiceDef model.ServiceDef
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	probes := make(scriptProbes)
	scripts := map[string]bool{}
	for _, d := range doc.ServiceDef.PolicyConditions {
		if d.Evaluator == "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator" {
			scripts[d.Name] = true
		}
	}
	var roles model.RangerRoles
	if len(roleData) > 0 {
		if err := json.Unmarshal(roleData, &roles); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range doc.Policies {
		items := p.PolicyItems
		if len(items) == 0 || len(p.ValiditySchedules) != 0 {
			continue
		}
		probe := fixtureProbe{policy: map[string]any{"id": p.ID}}
		if p.Version != nil {
			probe.policy["version"] = *p.Version
		}
		for _, item := range items {
			if !slices.ContainsFunc(item.Accesses, func(a model.PolicyItemAccess) bool { return a.Type == "select" && (a.IsAllowed == nil || *a.IsAllowed) }) {
				continue
			}
			for _, c := range item.Conditions {
				if !scripts[c.Type] || len(c.Values) == 0 {
					continue
				}
				probe.users = append(probe.users, item.Users...)
				probe.public = probe.public || slices.Contains(item.Groups, "public")
				for _, role := range roles.RangerRoles {
					if slices.Contains(item.Roles, role.Name) {
						probe.roles = append(probe.roles, role.Name)
						for _, u := range role.Users {
							probe.users = append(probe.users, u.Name)
						}
					}
				}
			}
		}
		if !probe.public && len(probe.users) == 0 {
			continue
		}
		db, schema, table := p.Resources["database"].Values, p.Resources["schema"].Values, p.Resources["table"].Values
		if len(p.Resources) == 3 && len(db) == 1 && len(schema) == 1 && len(table) == 1 {
			probes["table:"+db[0]+"/"+schema[0]+"/"+table[0]] = probe
		} else if db, ok := p.Resources["database"]; ok && len(p.Resources) == 1 {
			for _, name := range db.Values {
				probes["database:"+name] = probe
			}
		}
	}
	return probes
}

const probeDisabledReason = "JavaScript execution is disabled"

func fixtureJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func disabledProbeJSON(t *testing.T, id json.RawMessage, permission string, policy map[string]any) json.RawMessage {
	t.Helper()
	res := map[string]any{"decision": "DENY", "reason": probeDisabledReason, "permissions": map[string]any{
		permission: map[string]any{"permission": permission, "access": map[string]any{"decision": "DENY", "reason": probeDisabledReason, "policy": policy}},
	}}
	if len(id) > 0 && string(id) != "null" && string(id) != `""` {
		res["requestId"] = id
	}
	return fixtureJSON(t, res)
}

type probeAccess struct {
	Resource    struct{ Name string }
	Permissions []string
}

func (p scriptProbes) expected(t *testing.T, path, body string, java fixtureReply) (fixtureReply, bool) {
	t.Helper()
	if len(p) == 0 || (java.Status >= 400 && java.Status < 500) {
		return java, false
	}
	var req struct {
		RequestID json.RawMessage
		User      struct{ Name any }
		Access    probeAccess
		Accesses  []probeAccess
		Resource  struct{ Name string }
	}
	if json.Unmarshal([]byte(body), &req) != nil {
		return java, false
	}
	reply := func(raw json.RawMessage) (fixtureReply, bool) {
		return fixtureReply{200, "application/json", raw}, true
	}
	if strings.HasSuffix(path, "/permissions") {
		if scope, ok := p[req.Resource.Name]; ok && len(scope.roles) > 0 {
			var result map[string]any
			if err := json.Unmarshal(java.JSON, &result); err != nil {
				t.Fatal(err)
			}
			roles, ok := result["roles"].(map[string]any)
			if !ok {
				return java, false
			}
			for _, role := range scope.roles {
				entry := roles[role].(map[string]any)["select"].(map[string]any)
				entry["access"] = map[string]any{"decision": "DENY", "policy": scope.policy, "reason": probeDisabledReason}
			}
			return reply(fixtureJSON(t, result))
		}
	}
	project := func(access probeAccess, id, original json.RawMessage) (json.RawMessage, bool) {
		probe, ok := p[access.Resource.Name]
		if !ok && strings.HasPrefix(access.Resource.Name, "database:") {
			probe, ok = p["database:*"]
		}
		user, _ := req.User.Name.(string)
		if !ok || (!probe.public && !slices.Contains(probe.users, user)) || !slices.Contains(access.Permissions, "select") {
			return original, false
		}
		denial := disabledProbeJSON(t, id, "select", probe.policy)
		if len(access.Permissions) == 1 {
			return denial, true
		}
		// The mixed rights fixture also requests INSERT. Preserve its Java
		// observation and change only the selected permission.
		var result, restricted map[string]any
		if err := json.Unmarshal(original, &result); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(denial, &restricted); err != nil {
			t.Fatal(err)
		}
		result["permissions"].(map[string]any)["select"] = restricted["permissions"].(map[string]any)["select"]
		result["decision"], result["reason"] = "DENY", probeDisabledReason
		return fixtureJSON(t, result), true
	}
	if strings.HasSuffix(path, "/authorize") {
		if raw, ok := project(req.Access, req.RequestID, java.JSON); ok {
			return reply(raw)
		}
	}
	if strings.HasSuffix(path, "/authorizeMulti") {
		var batch struct {
			RequestID json.RawMessage   `json:"requestId,omitempty"`
			Decision  string            `json:"decision"`
			Reason    string            `json:"reason,omitempty"`
			Accesses  []json.RawMessage `json:"accesses"`
		}
		if json.Unmarshal(java.JSON, &batch) != nil || len(batch.Accesses) != len(req.Accesses) {
			return java, false
		}
		changed := false
		allDenied := true
		for i, a := range req.Accesses {
			raw, ok := project(a, nil, batch.Accesses[i])
			batch.Accesses[i] = raw
			changed = changed || ok
			var r struct{ Decision string }
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			allDenied = allDenied && r.Decision == "DENY"
		}
		if changed {
			batch.Decision = "PARTIAL"
			if allDenied {
				batch.Decision, batch.Reason = "DENY", probeDisabledReason
			}
			return reply(fixtureJSON(t, batch))
		}
	}
	return java, false
}
