package policyevaluator

import (
	"testing"

	"github.com/dop251/goja"
)

func TestOrdinaryGojaGroupKeys(t *testing.T) {
	vm := goja.New()
	for _, source := range []string{"[1][0]", "parseInt('1')", "Number('1')", "'a'+String('b')", "`ab`",
		"(function(i){var n=1; return i ? n : [1][0]})(true)", "[-1][0]"} {
		value, err := vm.RunString(source)
		if err != nil {
			t.Fatal(err)
		}
		if class, _ := goja.RhinoGroupText(value); class != "" || goja.RhinoNumberClass(value) != "" {
			t.Fatalf("ordinary Goja tagged %s", source)
		}
	}
}

func TestRawMapKeyRuntimeScope(t *testing.T) {
	ranger := goja.New()
	ranger.EnableRhinoGroupKeys()
	raw, err := ranger.RunString("String.raw`ab`")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		vm   *goja.Runtime
		size int64
	}{{"Ranger", ranger, 3}, {"standard", goja.New(), 1}} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.vm.Set("raw", raw); err != nil {
				t.Fatal(err)
			}
			for _, collection := range []string{"new Set(values)", "new Map(values.map(x => [x, 1]))"} {
				value, err := tc.vm.RunString("var values = [raw, raw, 'ab', String.raw`ab`]; " + collection + ".size")
				if err != nil || value.ToInteger() != tc.size {
					t.Fatalf("%s: got %v, err %v; want size %d", collection, value, err, tc.size)
				}
			}
		})
	}
}
