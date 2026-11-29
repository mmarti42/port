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
