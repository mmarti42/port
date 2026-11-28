package policyevaluator

import (
	"encoding/json"
	"os"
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
	standard := rows
	rows = nil
	read("greenplum/requestscripts/objects", &rows)
	rows = append(standard, rows...)
	for _, row := range rows {
		t.Run(row.Method+"/"+row.Script, func(t *testing.T) {
			profile := data.Profiles[row.Profile]
			req := model.AccessRequest{User: profile.User, UserGroups: profile.UserGroups, UserRoles: profile.UserRoles,
				UserStore: &data.UserStore, Tags: data.TagSets[profile.TagSet], Resource: data.Resource, AccessType: "select", Action: "query",
				AccessTime: &model.AccessTime{Time: time.UnixMilli(1767225600000)}}
			if len(req.Tags) > 0 {
				req.CurrentTag = &req.Tags[0]
			}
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
}
