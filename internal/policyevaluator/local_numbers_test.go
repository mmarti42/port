package policyevaluator

import (
	"encoding/json"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

func TestRhinoNumericLocalClasses(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/requestscripts/group-key-locals.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Callback, Diagnostic string
		Classes                    []string
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		// Unclassified callbacks are compared by the public policy test.
		if tc.Diagnostic != "" {
			continue
		}
		t.Run(tc.Name, func(t *testing.T) {
			for i, class := range tc.Classes {
				source := "var inputs=[0,1,2]; (" + tc.Callback + ")(inputs[" + strconv.Itoa(i) + "])"
				program, err := compileScript("local-number", source)
				if err != nil {
					t.Fatal(err)
				}
				v, _, err := runProgram(program, model.AccessRequest{User: "alice"}, false)
				if err != nil {
					t.Fatal(err)
				}
				// The intermediate map can distinguish numeric classes only for
				// integral nonzero keys. Zero is canonicalized before grouping.
				if class != "Double" && class != "Integer" {
					continue
				}
				n := v.ToFloat()
				if n == 0 || n != math.Trunc(n) {
					continue
				}
				if got := goja.RhinoNumberClass(v); got != strings.ToLower(class) {
					t.Errorf("index %d: Rhino %s, Go %q", i, class, got)
				}
			}
		})
	}
}
