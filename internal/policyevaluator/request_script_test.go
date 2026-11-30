package policyevaluator

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/model"
)

// The fixture contains the scalar assertions from four methods of Apache
// RangerRequestScriptEvaluatorTest. RequestScriptOracle evaluates the same input
// with the release engine/Rhino and independently checks every expected value.
func TestApacheRequestScriptValues(t *testing.T) {
	read := func(name string, dest any) {
		t.Helper()
		data, err := os.ReadFile("../../testdata/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(data, dest); err != nil {
			t.Fatal(err)
		}
	}
	var data struct {
		UserStore model.RangerUserStore
		Resource  model.AccessResource
		TagSets   map[string][]model.TagForEval
		Profiles  map[string]struct {
			User, TagSet          string
			UserGroups, UserRoles []string
			JSON                  bool
		}
	}
	var rows []struct {
		Method, Profile, Script string
		Expected                any
	}
	read("apache/requestscripts/profiles", &data)
	read("apache/requestscripts/cases", &rows)
	if len(rows) != 279 {
		t.Fatalf("got %d Apache cases", len(rows))
	}
	for _, fixture := range []string{"objects", "programs"} {
		extra := rows[:0:0]
		read("greenplum/requestscripts/"+fixture, &extra)
		rows = append(rows, extra...)
	}
	requestForProfile := func(name string) model.AccessRequest {
		profile := data.Profiles[name]
		req := model.AccessRequest{User: profile.User, UserGroups: profile.UserGroups, UserRoles: profile.UserRoles,
			UserStore: &data.UserStore, Tags: data.TagSets[profile.TagSet], Resource: data.Resource, AccessType: "select", Action: "query",
			AccessTime: &model.AccessTime{Time: time.UnixMilli(1767225600000)}}
		if len(req.Tags) > 0 {
			req.CurrentTag = &req.Tags[0]
		}
		return req
	}
	for _, row := range rows {
		t.Run(row.Method+"/"+row.Script, func(t *testing.T) {
			profile := data.Profiles[row.Profile]
			req := requestForProfile(row.Profile)
			program, err := compileScript(row.Method, row.Script)
			if err != nil {
				t.Fatal(err)
			}
			value, _, err := runProgram(program, req, profile.JSON)
			if err != nil {
				t.Fatal(err)
			}
			if value.Export() != row.Expected {
				t.Fatalf("got %#v; expected %#v", value.Export(), row.Expected)
			}
		})
	}
	var nullable []struct {
		Script   string
		Expected bool
	}
	read("greenplum/requestscripts/null_group_mapping", &nullable)
	request := model.AccessRequest{User: "alice", UserGroups: []string{"analysts"}, UserStore: &model.RangerUserStore{
		UserAttrMapping: map[string]map[string]string{"alice": {"clearance": "approved"}},
	}}
	for _, row := range nullable {
		p, err := compileScript("nullable", row.Script)
		if err != nil {
			t.Fatal(err)
		}
		got, err := runScript(scriptCondition{program: p}, request)
		if err != nil || got != row.Expected {
			t.Fatalf("%s: got %v, %v", row.Script, got, err)
		}
	}
	if _, err := newScriptRuntime(request, true); err == nil {
		t.Fatal("expected eager JSON initialization failure")
	}
	var resolverCases []struct {
		Template, Upstream string
		Rhino              *string
	}
	read("apache/requestscripts/resolver", &resolverCases)
	for _, row := range resolverCases {
		t.Run("RangerRequestExprResolver/"+row.Template, func(t *testing.T) {
			template, err := compileLegacyTemplate(row.Template)
			if err != nil {
				t.Fatal(err)
			}
			expected := row.Upstream
			if row.Rhino != nil {
				expected = *row.Rhino
			}
			got, err := template.resolve(requestForProfile("attributes"))
			if err != nil || got != expected {
				t.Fatalf("release Rhino %q, Go %q (%v), Apache test expectation %q", expected, got, err, row.Upstream)
			}
		})
	}
	var completions []struct{ Name, Template, Expected, JavaType, GoDiagnostic string }
	read("greenplum/requestscripts/outer-completion", &completions)
	for _, row := range completions {
		t.Run("outer-completion/"+row.Name, func(t *testing.T) {
			template, err := compileLegacyTemplate(row.Template)
			if err == nil && template.evalDisabled {
				if value, err := template.resolve(requestForProfile("attributes")); value != "" || !errors.Is(err, ErrEvalDisabled) {
					t.Fatalf("eval template: %q, %v", value, err)
				}
				return
			}
			if row.GoDiagnostic != "" {
				if err == nil || !strings.Contains(err.Error(), row.GoDiagnostic) {
					t.Fatalf("wanted %q, got %v", row.GoDiagnostic, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := template.resolve(requestForProfile("attributes"))
			if row.JavaType != "" {
				if err == nil || !strings.Contains(err.Error(), "nonportable object") {
					t.Fatalf("wanted object identity diagnostic for %s; got %q (%v)", row.JavaType, got, err)
				}
			} else if err != nil || got != row.Expected {
				t.Fatalf("release Rhino %q, Go %q (%v)", row.Expected, got, err)
			}
		})
	}
	var templates []struct{ Method, Profile, Template, Expected string }
	read("greenplum/requestscripts/templates", &templates)
	for _, row := range templates {
		t.Run(row.Method, func(t *testing.T) {
			template, err := compileLegacyTemplate(row.Template)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				got, err := template.resolve(requestForProfile(row.Profile))
				if template.evalDisabled {
					if got != "" || !errors.Is(err, ErrEvalDisabled) {
						t.Fatalf("eval template: %q, %v", got, err)
					}
					continue
				}
				if err != nil || got != row.Expected {
					t.Fatalf("got %q, %v; want %q", got, err, row.Expected)
				}
			}
		})
	}
	var scores struct {
		Script string
		Cases  []struct {
			Attributes map[string]string
			Expected   bool
		}
	}
	read("greenplum/requestscripts/tag_scores", &scores)
	var absentMembers []string
	read("greenplum/requestscripts/tag_absent_members", &absentMembers)
	program, err := compileScript("tag-score", scores.Script)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range scores.Cases {
		req := model.AccessRequest{CurrentTag: &model.TagForEval{Type: "SCORE", Attributes: row.Attributes, MatchType: "SELF"}}
		got, err := runScript(scriptCondition{program: program}, req)
		if err != nil || got != row.Expected {
			t.Fatalf("attributes %v: got %v, %v; want %v", row.Attributes, got, err, row.Expected)
		}
		for _, source := range absentMembers {
			member, err := compileScript("tag-property", source)
			if err != nil {
				t.Fatal(err)
			}
			got, err := runScript(scriptCondition{program: member}, req)
			if err != nil || !got {
				t.Fatalf("%s with attributes %v: %t, %v", source, row.Attributes, got, err)
			}
		}
	}
}
