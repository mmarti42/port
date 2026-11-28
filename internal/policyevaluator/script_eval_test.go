package policyevaluator

import (
	"strings"
	"sync"
	"testing"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/mmarti42/port/internal/model"
)

func TestLiteralEvalRuntimeGuard(t *testing.T) {
	// With the guard unset Goja still executes its normal direct and indirect
	// eval and Function. The host metadata has no effect in this mode.
	vm := goja.New()
	value, err := vm.RunString("function scale(x){eval('x *= 2');return x}; scale(5) + (0,eval)('2') + Function('return 3')()")
	if err != nil || value.ToInteger() != 15 {
		t.Fatalf("default Goja eval: %v, %v", value, err)
	}
	outer, err := parser.ParseFile(nil, "eval-call", "eval('4', 8, 9)", 0, parser.WithDisableSourceMaps)
	if err != nil {
		t.Fatal(err)
	}
	body, err := parser.ParseFile(nil, "<eval>", "7", 0, parser.WithDisableSourceMaps)
	if err != nil {
		t.Fatal(err)
	}
	outer.Body[0].(*ast.ExpressionStatement).Expression.(*ast.CallExpression).CheckedEval = body
	code, err := goja.CompileAST(outer, false)
	if err != nil {
		t.Fatal(err)
	}
	value, err = vm.RunProgram(code)
	if err != nil || value.ToInteger() != 4 {
		t.Fatalf("metadata with guard unset: %v, %v", value, err)
	}
	state, err := newScriptRuntime(model.AccessRequest{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = state.vm.RunProgram(code); err == nil || state.ctx.err == nil {
		t.Fatal("mismatched literal text and its checked AST were accepted")
	}
	for _, source := range []string{
		"try{eval('2')}catch(e){true}",
		"try{(0,eval)('2')}catch(e){true}",
		"try{Function('return 2')()}catch(e){true}",
	} {
		state, err := newScriptRuntime(model.AccessRequest{}, false)
		if err != nil {
			t.Fatal(err)
		}
		// Use an ordinary unannotated Goja program to check the runtime guard
		// independently of the Store's earlier static rejection.
		raw, err := goja.Compile("unchecked", source, false)
		if err != nil {
			t.Fatal(err)
		}
		value, _, err := state.run(&compiledScript{code: raw})
		if value != nil || err == nil || !strings.Contains(err.Error(), "dynamically compiled policy code") {
			t.Errorf("%s: unchecked program produced %v, %v", source, value, err)
		}
	}
}

func TestConcurrentCheckedEval(t *testing.T) {
	p, err := compileScript("shared", "function f(n){return eval(\"eval('n*2') + 1\");} f(3)")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 32; j++ {
				v, _, err := runProgram(p, model.AccessRequest{}, false)
				if err != nil || v.ToInteger() != 7 {
					t.Errorf("parallel eval: %v, %v", v, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestMalformedConditionStillInitializesRequestContext(t *testing.T) {
	p, err := compileScript("condition", "REQ.user; var n = ;")
	if err != nil {
		t.Fatal(err)
	}
	req := model.AccessRequest{User: "alice", UserGroups: []string{"staff"}, UserStore: &model.RangerUserStore{
		UserAttrMapping: map[string]map[string]string{"alice": {}},
	}}
	if got, err := runScript(scriptCondition{program: p, needsJSON: true}, req); got || err == nil {
		t.Fatalf("expected eager context initialization failure, got %v/%v", got, err)
	}
	if got, err := runScript(scriptCondition{program: p}, req); got || err != nil {
		t.Fatalf("expected the initial ctx.result, got %v/%v", got, err)
	}
}

func BenchmarkCheckedEval(b *testing.B) {
	for _, source := range []string{"function f(n){return n*2+1};f(3)", "function f(n){return eval('n*2+1')};f(3)"} {
		p, err := compileScript("bench", source)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(source, func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					v, _, err := runProgram(p, model.AccessRequest{}, false)
					if err != nil || v.ToInteger() != 7 {
						b.Errorf("eval: %v, %v", v, err)
						return
					}
				}
			})
		})
	}
}

func BenchmarkCompileCheckedEval(b *testing.B) {
	for _, source := range []string{"function f(n){return n*2+1};f(3)", "function f(n){return eval('n*2+1')};f(3)"} {
		b.Run(source, func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if _, err := compileScript("bench", source); err != nil {
						b.Error(err)
						return
					}
				}
			})
		})
	}
}
