package scriptcheck

import (
	"strings"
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

func TestMalformedExpressionClosureCondition(t *testing.T) {
	for _, tc := range []struct {
		source   string
		rejected bool
	}{
		{"function f(x) if(x) true;f(true)", false},
		{"ctx.setResult(true); function f(x) if (x) x+1; else x-1; true", false},
		{"var label='таблица';\r\nfunction f(x) if(x) x + 1; f(true)", false},
		{"ctx.notARangerMethod(); function f(x) if(x) true; f(true)", true},
		{"function f(x) if(x) ctx.notARangerMethod(); f(true)", true},
		{"function f(x) if(x) true; ctx.notARangerMethod()", true},
		{"var x = if(true) true", true},
	} {
		program, err := New(false).ParseStatic("policy", tc.source)
		if program != nil || (err != nil) != tc.rejected || err != nil && !strings.Contains(err.Error(), "Unexpected token if") {
			t.Errorf("%q: program=%v, err=%v", tc.source, program != nil, err)
		}
	}
}
