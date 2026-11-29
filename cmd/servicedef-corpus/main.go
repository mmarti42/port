// Command servicedef-corpus prepares synthetic ObjectRightsHttpCorpus inputs
// and strictly replays its genuine Ranger HTTP observations on the Go PDP.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/pdprest"
	"github.com/mmarti42/port/internal/policystore"
)

var identifier = regexp.MustCompile(`^[a-z][a-z0-9_.-]*$`)

type matrix struct {
	Objects map[string][]string `json:"objects"`
}

type plan struct {
	Definition    json.RawMessage     `json:"serviceDef"`
	Objects       map[string][]string `json:"objects"`
	Paths         map[string][]string `json:"paths"`
	Origin        map[string]string   `json:"rightsOrigin"`
	InputSHA      string              `json:"inputSHA256"`
	RightsSHA     string              `json:"rightsSHA256"`
	DefinitionSHA string              `json:"definitionSHA256"`
	InputKind     string              `json:"inputKind"`
}

func main() {
	definition := flag.String("service-def", "", "local RangerServiceDef JSON, or downloaded ServicePolicies.serviceDef")
	rights := flag.String("rights", "", "local explicit object-to-rights matrix, required when restrictions are absent")
	out := flag.String("out", "", "output directory for synthetic source.json and plan.json")
	verify := flag.String("verify", "", "strictly replay a frozen ObjectRightsHttpCorpus directory")
	transaction := flag.String("run", "", "publish a complete isolated acceptance run in this output directory")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "servicedef acceptance: unexpected positional arguments")
		os.Exit(1)
	}
	var err error
	if *transaction != "" {
		if *out != "" || *verify != "" {
			err = errors.New("-run cannot be combined with -out or -verify")
		} else {
			err = transactionRun(*definition, *rights, *transaction)
		}
	} else {
		err = run(*definition, *rights, *out, *verify)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "servicedef acceptance:", err)
		os.Exit(1)
	}
}

func run(definition, rights, out, verify string) error {
	if verify != "" {
		if definition != "" || rights != "" || out != "" {
			return errors.New("-verify cannot be combined with generator flags")
		}
		return verifyPublished(verify)
	}
	if definition == "" || out == "" {
		return errors.New("provide -service-def and -out, or -verify")
	}
	raw, err := os.ReadFile(definition)
	if err != nil {
		return err
	}
	fmt.Printf("SERVICEDEF_CANDIDATE path=%q sha256=%x\n", definition, sha256.Sum256(raw))
	var explicit matrix
	rightsRaw := []byte("null\n")
	if rights != "" && rights != "-" {
		data, err := os.ReadFile(rights)
		if err != nil {
			return err
		}
		if err := decode(data, &explicit); err != nil {
			return fmt.Errorf("rights matrix: %w", err)
		}
		if len(explicit.Objects) == 0 {
			return errors.New("rights matrix requires nonempty objects")
		}
		rightsRaw = data
	}
	p, def, err := prepare(raw, explicit)
	if err != nil {
		return err
	}
	p.RightsSHA = fmt.Sprintf("%x", sha256.Sum256(rightsRaw))
	source := buildSource(p, def)
	if err := os.MkdirAll(out, 0755); err != nil {
		return err
	}
	for name, value := range map[string]any{"source.json": source, "plan.json": p} {
		if err := write(filepath.Join(out, name), value); err != nil {
			return err
		}
	}
	for name, data := range map[string][]byte{"definition-input.json": p.Definition, "rights-input.json": rightsRaw} {
		if err := os.WriteFile(filepath.Join(out, name), data, 0644); err != nil {
			return err
		}
	}
	fmt.Printf("SERVICEDEF_INPUT %s definitionSHA256=%s kind=%s: %d object types, %d explicit single-right policies; no downloaded policies or principals used\n", p.InputSHA, p.DefinitionSHA, p.InputKind, len(p.Objects), len(source["policies"].([]any)))
	return nil
}

// decode rejects duplicate members and trailing JSON before either engine sees
// the input. Thus no class selector can have different first/last meanings.
func decode(data []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var walk func() error
	walk = func() error {
		token, err := d.Token()
		if err != nil {
			return err
		}
		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					key, err := d.Token()
					if err != nil {
						return err
					}
					name := key.(string)
					if seen[name] {
						return fmt.Errorf("duplicate JSON member %q", name)
					}
					seen[name] = true
					if err := walk(); err != nil {
						return err
					}
				}
			case '[':
				for d.More() {
					if err := walk(); err != nil {
						return err
					}
				}
			default:
				return errors.New("unexpected closing JSON delimiter")
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("expected exactly one JSON document")
	}
	bound := json.NewDecoder(bytes.NewReader(data))
	bound.UseNumber()
	return bound.Decode(target)
}

func prepare(raw []byte, explicit matrix) (plan, model.ServiceDef, error) {
	var object map[string]json.RawMessage
	var def model.ServiceDef
	p := plan{Objects: map[string][]string{}, Paths: map[string][]string{}, Origin: map[string]string{}, InputSHA: fmt.Sprintf("%x", sha256.Sum256(raw))}
	p.InputKind = "bare"
	if err := decode(raw, &object); err != nil {
		return p, def, err
	}
	if child, ok := object["serviceDef"]; ok {
		raw = child
		p.InputKind = "wrapper.serviceDef"
	}
	p.DefinitionSHA = fmt.Sprintf("%x", sha256.Sum256(raw))
	if err := json.Unmarshal(raw, &def); err != nil {
		return p, def, err
	}
	if def.Name != "greenplum" {
		return p, def, errors.New("serviceDef.name must be greenplum")
	}
	if len(def.ContextEnrichers) != 0 {
		return p, def, errors.New("contextEnrichers are not accepted by this local synthetic profile; no retriever is started")
	}
	if sep := def.Options["rrnResourceSepChar"]; sep != "" && sep != "/" {
		return p, def, errors.New("this corpus requires rrnResourceSepChar=/")
	}
	if err := safeClasses(raw); err != nil {
		return p, def, err
	}
	if len(def.Resources) == 0 || len(def.AccessTypes) == 0 {
		return p, def, errors.New("serviceDef requires resources and accessTypes")
	}
	fields, children := map[string]model.ResourceDef{}, map[string]bool{}
	for _, r := range def.Resources {
		if !identifier.MatchString(r.Name) {
			return p, def, fmt.Errorf("unsupported resource identifier %q", r.Name)
		}
		if _, exists := fields[r.Name]; exists {
			return p, def, fmt.Errorf("duplicate resource %q", r.Name)
		}
		fields[r.Name], children[r.Parent] = r, true
	}
	known := map[string]bool{}
	for _, a := range def.AccessTypes {
		if !identifier.MatchString(a.Name) || known[a.Name] {
			return p, def, fmt.Errorf("invalid or duplicate access type %q", a.Name)
		}
		known[a.Name] = true
	}
	for _, a := range def.AccessTypes {
		for _, implied := range a.ImpliedGrants {
			if !known[implied] {
				return p, def, fmt.Errorf("unknown implied access %q", implied)
			}
		}
	}
	for _, r := range def.Resources {
		path, seen := []string{}, map[string]bool{}
		if !children[r.Name] && r.IsValidLeaf != nil && !*r.IsValidLeaf {
			return p, def, fmt.Errorf("terminal resource %q is explicitly not a valid leaf", r.Name)
		}
		for name := r.Name; name != ""; {
			parent, ok := fields[name]
			if !ok {
				return p, def, fmt.Errorf("unknown resource parent %q", name)
			}
			if seen[name] {
				return p, def, fmt.Errorf("cyclic resource hierarchy at %q", name)
			}
			seen[name], path = true, append(path, name)
			if parent.Parent != "" {
				if ancestor, exists := fields[parent.Parent]; exists && ancestor.Level >= parent.Level {
					return p, def, fmt.Errorf("levels must increase along parent path at %q", name)
				}
			}
			name = parent.Parent
		}
		slices.Reverse(path)
		leaf := !children[r.Name]
		if r.IsValidLeaf != nil {
			leaf = *r.IsValidLeaf
		}
		if !leaf {
			if _, ok := explicit.Objects[r.Name]; ok {
				return p, def, fmt.Errorf("matrix contains non-leaf object %q", r.Name)
			}
			continue
		}
		allowed := r.AccessTypeRestrictions
		origin := "serviceDef.accessTypeRestrictions"
		if values, exists := explicit.Objects[r.Name]; exists {
			if len(allowed) != 0 {
				for _, v := range values {
					if !slices.Contains(allowed, v) {
						return p, def, fmt.Errorf("matrix right %q is outside %s.accessTypeRestrictions", v, r.Name)
					}
				}
			}
			allowed, origin = values, "explicit matrix"
		}
		if len(allowed) == 0 {
			return p, def, fmt.Errorf("object %q has no accessTypeRestrictions; provide its explicit rights matrix", r.Name)
		}
		used := map[string]bool{}
		for _, right := range allowed {
			if !known[right] || used[right] {
				return p, def, fmt.Errorf("object %q has unknown or duplicate right %q", r.Name, right)
			}
			used[right] = true
		}
		p.Objects[r.Name], p.Paths[r.Name], p.Origin[r.Name] = slices.Clone(allowed), path, origin
	}
	for name := range explicit.Objects {
		if _, exists := p.Objects[name]; !exists {
			return p, def, fmt.Errorf("unknown matrix object %q", name)
		}
	}
	if len(p.Objects) == 0 {
		return p, def, errors.New("no valid leaf objects to test")
	}
	p.Definition = slices.Clone(raw)
	return p, def, nil
}

// Restrict class-bearing slots before Java starts. The accepted matchers and
// evaluators are pinned Ranger stock classes. No condition values are generated.
func safeClasses(raw []byte) error {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	allowed := map[string]map[string]bool{
		"matcher":   {"org.apache.ranger.plugin.resourcematcher.RangerDefaultResourceMatcher": true, "org.apache.ranger.plugin.resourcematcher.RangerPathResourceMatcher": true, "org.apache.ranger.plugin.resourcematcher.RangerURLResourceMatcher": true},
		"evaluator": {"org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator": true, "org.apache.ranger.plugin.conditionevaluator.RangerScriptTemplateConditionEvaluator": true},
		"implClass": {}, "enricher": {}, "className": {},
	}
	var walk func(any) error
	walk = func(v any) error {
		switch item := v.(type) {
		case map[string]any:
			for key, child := range item {
				if names, checked := allowed[key]; checked && child != nil && child != "" {
					name, ok := child.(string)
					if !ok || !names[name] {
						return fmt.Errorf("unapproved class selector %s=%v", key, child)
					}
				}
				if err := walk(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range item {
				if err := walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(value)
}

func buildSource(p plan, def model.ServiceDef) map[string]any {
	policies, tests := []any{}, []any{}
	for _, resource := range def.Resources {
		rights, ok := p.Objects[resource.Name]
		if !ok {
			continue
		}
		for grantIndex, grant := range rights {
			id := 8100 + len(policies)
			allowed, adjacent := "only_"+resource.Name+"_"+grant, "absent_"+resource.Name+"_"+grant
			if len(rights) > 1 {
				adjacent = "only_" + resource.Name + "_" + rights[(grantIndex+1)%len(rights)]
			}
			elements, policyResources := map[string]string{}, map[string]any{}
			for _, name := range p.Paths[resource.Name] {
				value := "sample_" + name
				if name == resource.Name {
					value = allowed
				}
				elements[name], policyResources[name] = value, map[string]any{"values": []string{value}}
			}
			policies = append(policies, map[string]any{"id": id, "version": id + 3, "name": "synthetic_" + resource.Name + "_" + grant, "isEnabled": true, "isAuditEnabled": true, "resources": policyResources, "policyItems": []any{map[string]any{"users": []string{"reader"}, "accesses": []any{map[string]any{"type": grant, "isAllowed": true}}}}})
			for _, right := range rights {
				for _, user := range []string{"reader", "other"} {
					for _, leaf := range []string{allowed, adjacent} {
						copyElements := map[string]string{}
						for name, value := range elements {
							copyElements[name] = value
						}
						copyElements[resource.Name] = leaf
						tests = append(tests, map[string]any{"caseGroup": resource.Name + "-grant-" + grant, "request": map[string]any{"resource": map[string]any{"elements": copyElements, "ownerUser": "owner"}, "resourceMatchingScope": "SELF", "user": user, "userGroups": []string{}, "accessType": right, "accessTime": "2025-02-01T00:00:00Z"}})
					}
				}
			}
		}
	}
	return map[string]any{"serviceName": "gpdb_dev", "serviceId": 1, "policyVersion": 1, "serviceDef": p.Definition, "policies": policies, "roles": map[string]any{"serviceName": "gpdb_dev", "roleVersion": 1, "rangerRoles": []any{}}, "tests": tests, "casePrefix": "USR"}
}

func replay(dir string) error { return replayCorpus(dir, true, false) }

func replayCorpus(dir string, freshJava, saveReport bool) error {
	read := func(name string) ([]byte, error) {
		if name != filepath.Base(name) || name == "." || name == ".." {
			return nil, errors.New("fixture documents must be sibling basenames")
		}
		return os.ReadFile(filepath.Join(dir, name))
	}
	var suite httpSuite
	raw, err := read("http.json")
	if err != nil {
		return err
	}
	if err := decode(raw, &suite); err != nil {
		return err
	}
	if len(suite.Cases) == 0 {
		return errors.New("empty HTTP corpus")
	}
	for _, row := range suite.Cases {
		if len(row.ExpectedGo) != 0 {
			return errors.New("forbidden ExpectedGo override")
		}
	}
	if err := validateCorpus(dir, suite, freshJava); err != nil {
		return err
	}
	policies, err := read(suite.Snapshot)
	if err != nil {
		return err
	}
	var snapshot struct {
		ServiceDef json.RawMessage
		Policies   []model.Policy
	}
	if err := decode(policies, &snapshot); err != nil {
		return err
	}
	if err := safeClasses(snapshot.ServiceDef); err != nil {
		return err
	}
	var def model.ServiceDef
	if err := json.Unmarshal(snapshot.ServiceDef, &def); err != nil {
		return err
	}
	if len(def.ContextEnrichers) != 0 {
		return errors.New("replay forbids context enrichers")
	}
	controls, err := grantControls(def, snapshot.Policies)
	if err != nil {
		return err
	}
	roles, err := read(suite.RolesFile)
	if err != nil {
		return err
	}
	cache, err := os.MkdirTemp("", "servicedef-acceptance-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(cache)
	var observations []any
	for _, phase := range []string{"install", "restore"} {
		store, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{CacheFile: filepath.Join(cache, "cache.json")})
		if err != nil {
			return err
		}
		if phase == "install" {
			err = store.Install(policies, roles)
		} else {
			err = store.RestoreCache()
		}
		if err != nil {
			return fmt.Errorf("%s: %w", phase, err)
		}
		h, err := pdprest.New(store, "gpdb_dev", func(r *http.Request) string { return r.Header.Get("X-Probe-Caller") }, map[string][]string{"gpdb_dev": {"delegate"}})
		if err != nil {
			return err
		}
		server := httptest.NewServer(h)
		client := &http.Client{Timeout: 15 * time.Second}
		counts, seen := map[string]int{}, map[string]bool{}
		confirmedGrants := map[int64]bool{}
		for _, row := range suite.Cases {
			if row.Name == "" || seen[row.Name] || len(row.ExpectedGo) > 0 {
				server.Close()
				return errors.New("duplicate/empty case or forbidden ExpectedGo override")
			}
			seen[row.Name] = true
			if !slices.Contains([]string{"/authz/v1/authorize", "/authz/v1/authorizeMulti", "/authz/v1/permissions"}, row.Path) {
				server.Close()
				return fmt.Errorf("invalid local route %q", row.Path)
			}
			request, err := http.NewRequest(http.MethodPost, server.URL+row.Path, strings.NewReader(row.Body))
			if err != nil {
				server.Close()
				return err
			}
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-Probe-Caller", row.Caller)
			response, err := client.Do(request)
			if err != nil {
				server.Close()
				return err
			}
			data, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil {
				server.Close()
				return err
			}
			var actual any
			if err := decode(data, &actual); err != nil {
				server.Close()
				return err
			}
			if response.StatusCode != row.Expected.Status || response.Header.Get("Content-Type") != row.Expected.ContentType || !reflect.DeepEqual(actual, row.Expected.JSON) {
				server.Close()
				return fmt.Errorf("%s/%s Java=%d %s %v Go=%d %s %s", phase, row.Name, row.Expected.Status, row.Expected.ContentType, row.Expected.JSON, response.StatusCode, response.Header.Get("Content-Type"), data)
			}
			label := "permissions"
			var controlRequest struct {
				User   struct{ Name string }
				Access *struct {
					Resource    struct{ Name string }
					Permissions []string
				}
			}
			if err := json.Unmarshal([]byte(row.Body), &controlRequest); err != nil {
				server.Close()
				return err
			}
			if controlRequest.Access != nil && len(controlRequest.Access.Permissions) == 1 {
				body, _ := actual.(map[string]any)
				if controlRequest.User.Name == "other" && body["decision"] != "DENY" {
					server.Close()
					return fmt.Errorf("%s/%s: synthetic ungranted subject must be DENY", phase, row.Name)
				}
				key := controlRequest.Access.Resource.Name + "\x00" + controlRequest.Access.Permissions[0]
				if control, ok := controls[key]; ok && controlRequest.User.Name == "reader" {
					if response.StatusCode != 200 || body["decision"] != "ALLOW" {
						server.Close()
						return fmt.Errorf("%s/%s: explicit single-right grant %d did not ALLOW in both engines", phase, row.Name, control.ID)
					}
					if err := checkGrantNode(body, controlRequest.Access.Permissions[0], control); err != nil {
						server.Close()
						return fmt.Errorf("%s/%s: %w", phase, row.Name, err)
					}
					confirmedGrants[control.ID] = true
				}
			}
			if object, ok := actual.(map[string]any); ok {
				if decision, ok := object["decision"].(string); ok {
					label = decision
				}
			}
			counts[label]++
		}
		client.CloseIdleConnections()
		server.Close()
		if len(confirmedGrants) != len(controls) {
			return fmt.Errorf("%s: observed positive grants %d/%d", phase, len(confirmedGrants), len(controls))
		}
		fmt.Printf("SERVICEDEF_STRICT %s: %d/%d complete HTTP responses, %d explicit grants confirmed, counts=%v\n", phase, len(suite.Cases), len(suite.Cases), len(confirmedGrants), counts)
		observations = append(observations, map[string]any{"phase": phase, "requests": len(suite.Cases), "grantsConfirmed": len(confirmedGrants), "counts": counts})
	}
	if saveReport {
		return write(filepath.Join(dir, "go-replay.json"), observations)
	}
	var previous any
	if err := readJSONFile(filepath.Join(dir, "go-replay.json"), &previous); err != nil {
		return err
	}
	if !sameNode(previous, observations) {
		return errors.New("stored Go replay report differs from the fresh complete replay")
	}
	return nil
}

// Require a positive single-permission control for every synthetic grant. A
// definition that makes both engines DENY everything cannot pass.
type grantControl struct{ ID, Version int64 }

func grantControls(def model.ServiceDef, policies []model.Policy) (map[string]grantControl, error) {
	levels := map[string]int{}
	for _, resource := range def.Resources {
		levels[resource.Name] = resource.Level
	}
	controls := map[string]grantControl{}
	for _, policy := range policies {
		if policy.Version == nil || policy.IsEnabled == nil || !*policy.IsEnabled {
			return nil, errors.New("synthetic grant must be enabled and versioned")
		}
		if len(policy.PolicyItems) != 1 || len(policy.PolicyItems[0].Accesses) != 1 || len(policy.PolicyItems[0].Users) != 1 || policy.PolicyItems[0].Users[0] != "reader" {
			return nil, errors.New("replay requires synthetic single-right reader grants")
		}
		var path []string
		for name := range policy.Resources {
			path = append(path, name)
		}
		slices.SortFunc(path, func(a, b string) int { return levels[a] - levels[b] })
		var values []string
		for _, name := range path {
			if len(policy.Resources[name].Values) != 1 {
				return nil, errors.New("synthetic resource requires one literal")
			}
			values = append(values, policy.Resources[name].Values[0])
		}
		if len(path) == 0 {
			return nil, errors.New("empty synthetic resource")
		}
		key := path[len(path)-1] + ":" + strings.Join(values, "/") + "\x00" + policy.PolicyItems[0].Accesses[0].Type
		if _, exists := controls[key]; exists {
			return nil, errors.New("duplicate synthetic single-right grant")
		}
		controls[key] = grantControl{ID: policy.ID, Version: *policy.Version}
	}
	return controls, nil
}

func write(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0644)
}
