package scriptcheck

import (
	"testing"

	"github.com/dop251/goja"
	"github.com/dop251/goja/parser"
)

func TestRhinoForEachIsOptIn(t *testing.T) {
	const source = "var sum=0;for each(let n in {p:2,q:3})sum+=n;sum"
	for _, options := range [][]parser.Option{nil, {parser.WithRhinoExpressionClosures}} {
		if _, err := parser.ParseFile(nil, "standard", source, 0, options...); err == nil {
			t.Fatal("ordinary grammar accepted Rhino value enumeration")
		}
	}
	vm := goja.New()
	value, err := vm.RunString("typeof StopIteration")
	if err != nil || value.String() != "undefined" {
		t.Fatalf("normal Goja global changed: %v, %v", value, err)
	}
	ast, err := parser.ParseFile(nil, "rhino", source, 0, parser.WithRhinoForEach)
	if err != nil {
		t.Fatal(err)
	}
	program, err := goja.CompileAST(ast, false)
	if err != nil {
		t.Fatal(err)
	}
	vm.EnableRhinoIteration(nil)
	value, err = vm.RunProgram(program)
	if err != nil || value.ToInteger() != 5 {
		t.Fatalf("Rhino loop = %v, %v", value, err)
	}
}
