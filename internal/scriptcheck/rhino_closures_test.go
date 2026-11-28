package scriptcheck

import (
	"testing"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
)

func TestRhinoExpressionClosureParserOption(t *testing.T) {
	const source = "function increment(x) (((x + 1)))"
	if _, err := parser.ParseFile(nil, "standard", source, 0); err == nil {
		t.Fatal("ordinary Goja parser accepted the Rhino extension")
	}
	program, err := parser.ParseFile(nil, "policy", source+"; increment(1);", 0, parser.WithRhinoExpressionClosures)
	if err != nil {
		t.Fatal(err)
	}
	fn := program.Body[0].(*ast.FunctionDeclaration).Function
	if fn.Source != source {
		t.Errorf("wrong expression closure source: %q", fn.Source)
	}
	if _, ok := fn.Body.List[0].(*ast.ReturnStatement); !ok {
		t.Fatalf("expected a returned expression, got %T", fn.Body.List[0])
	}
}
