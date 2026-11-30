package policyevaluator

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestPolicyEvalBan(t *testing.T) {
	for _, source := range []string{
		"eval('read'); var broken = ;", "var broken = ; eval('read')", "eval(", "if (true) { eval('yes');",
		"eval('true')", "(0, eval)('true')", "var alias=eval; alias('true')", "eval(1)", "eval()",
		"Function(\"return eval('true')\")()", "true || (new Function(\"return eval('true')\"))()",
		"var f=Function(\"return eval('true')\");true",
		"var s=\"return eval('true')\";true || Function(s)()",
		"var prefix='return ';const s=prefix+\"eval('true')\";Function(s)()",
		"var a='return ev',b=\"al('true')\";Function(a+b)()",
		"function make(){return new Function(\"return eval('true')\")};true",
		"Function(true?'return true':\"return eval('true')\")()",
		"var src=String(ctx.getUser())==='reader'?'return true':\"return eval('true')\";Function(src)()",
		"function pick(s){return Function(s)()};pick('return false');pick(\"return eval('true')\")",
		"var src='return true';if(false){src=\"return eval('true')\"};Function(src)()",
		"function unused(){ return eval?.('true') }; true", "if(false) globalThis.eval('1');true",
		"function unused(){const g=globalThis; return g.eval};true",
		"const key='e'+'val'; function unused(){ return globalThis[key] };true",
		"function unused(){const {eval: myFn}=globalThis;return myFn};true",
		"globalThis?.['eval'](1)", "globalThis['e'+'val']", "globalThis[`eval`]",
		"var object={eval}; true", "globalThis.\\u0065val", "Reflect.get(globalThis, 'eval')",
		"try { ctx.setResult(true); eval('1') } catch(e) { ctx.setResult(true) }; true",
	} {
		t.Run(source, func(t *testing.T) {
			if !UsesDisabledEval(source) {
				t.Fatal("missed static reference")
			}
			p, err := compileScript("condition", source)
			if err != nil {
				t.Fatal(err)
			}
			value, result, err := runProgram(p, model.AccessRequest{}, false)
			if value != nil || result || !errors.Is(err, ErrEvalDisabled) {
				t.Fatalf("value=%v result=%t error=%v", value, result, err)
			}
		})
	}
	for _, source := range []string{
		"/* eval() */ true", "'eval' === 'eval'", "function evaluate(){return true};evaluate()",
		"Function(\"return 'eval'\")()==='eval'",
		"var s=\"return 'eval'\";Function(s)()==='eval'",
		"function f(Function){return Function(true?'return true':\"return eval('true')\")()};f(function(s){return function(){return true}})",
		"var src='return true';var copy=src;src=\"return eval('true')\";Function(copy)()",
		"var src='return true';Function(src)();src=\"return eval('true')\"",
		"var src=\"return eval('true')\";src='return false';!Function(src)()",
		"var src=true?'return true':'return false';var copy=src;src=\"return eval('true')\";Function(copy)()",
		"function f(Function){return Function(\"return eval('true')\")()}; f(function(s){return function(){return true}})",
		"var object={eval:function(){return true}};object.eval()", "({eval:true})['eval']",
		"(function(eval){ return eval() })(function(){return true})",
		"(function(){function eval(){return true};return eval()})()",
		"(function(){let eval=()=>true;return eval()})()",
		"(function(){const {eval: local}={eval:()=>true};return local()})()",
		"(function(){var eval=function(){return true};return eval()})()",
		"(function(globalThis){return globalThis.eval()})({eval:function(){return true}})",
		"(function(){const key='eval';const obj={eval:true};return obj[key]})()",
	} {
		t.Run(source, func(t *testing.T) {
			if UsesDisabledEval(source) {
				t.Fatal("ordinary script marked")
			}
			p, err := compileScript("ordinary", source)
			if err != nil {
				t.Fatal(err)
			}
			v, _, err := runProgram(p, model.AccessRequest{}, false)
			if err != nil || v == nil || !v.ToBoolean() {
				t.Fatalf("value=%v error=%v", v, err)
			}
		})
	}
}

func TestComputedEvalDenialIsLocalToRequest(t *testing.T) {
	for _, src := range []string{"globalThis[String(ctx.getRequestData())]", "function lookup(o,k){return o[k]};lookup(globalThis,'Array')", "(function(){return this[key]})()", "({globalThis})"} {
		if !UsesPotentialDisabledEval(src) {
			t.Errorf("missing potential global lookup: %s", src)
		}
	}
	for _, src := range []string{"'globalThis'", "/* this */ true", "(function(globalThis){return globalThis[key]})({})", "({globalThis: {}})"} {
		if UsesPotentialDisabledEval(src) {
			t.Errorf("unrelated lookup: %s", src)
		}
	}
	p, err := compileScript("computed", "try { globalThis[String(ctx.getRequestData())]; } catch(e) { ctx.setResult(true) }; true")
	if err != nil || p.evalDisabled {
		t.Fatalf("dynamic access was marked unconditionally: %v", err)
	}
	var wg sync.WaitGroup
	for _, key := range []string{"eval", "Object", "eval", "Array"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, _, err := runProgram(p, model.AccessRequest{RequestData: key}, false)
			if key == "eval" {
				if v != nil || !errors.Is(err, ErrEvalDisabled) {
					t.Errorf("lookup %q: %v %v", key, v, err)
				}
			} else if err != nil || v == nil || !v.ToBoolean() {
				t.Errorf("lookup %q: %v %v", key, v, err)
			}
		}()
	}
	wg.Wait()
}

func TestComputedEvalPropertyNames(t *testing.T) {
	var source strings.Builder
	source.WriteString("const p0='';")
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&source, "const p%d=p%d+p%d;", i, i-1, i-1)
	}
	source.WriteString("globalThis[p40+'eval']")
	if !UsesDisabledEval(source.String()) {
		t.Fatal("missed the constant property name")
	}
	if UsesDisabledEval("const key='eval'; const {key: unused}=globalThis; true") {
		t.Fatal("an ordinary literal property name used the value of a binding")
	}
	if !UsesDisabledEval("const key='eval'; const {[key]: unused}=globalThis; true") {
		t.Fatal("missed a computed property in a destructuring declaration")
	}
}

func TestDisabledEvalRequestExpression(t *testing.T) {
	template, err := compileLegacyTemplate("${{ctx.getUser()}}/${{false && eval('1')}}")
	if err != nil {
		t.Fatal(err)
	}
	if value, err := template.resolve(model.AccessRequest{User: "alice"}); value != "" || !errors.Is(err, ErrEvalDisabled) {
		t.Fatalf("%q %v", value, err)
	}
}

func TestEvalInMalformedPolicy(t *testing.T) {
	for _, source := range []string{
		"var x=; /* eval() */ true", "var x=; 'eval()'", "var x=; /eval/.test('eval')",
		"var x=; ({eval(){return true}}).eval()", "var x=; // eval()\n evaluate()",
	} {
		if UsesDisabledEval(source) {
			t.Errorf("reported eval in %q", source)
		}
	}
	for _, source := range []string{"var x=; eval('allow')", "var x=; (0,eval)('allow')", "var x=; globalThis['e'+'val']; var y=;", "@ eval('allow')",
		"function f(x) if(x) eval('allow'); f(true)", "eval('allow'); function f(x) if(x) true"} {
		if !UsesDisabledEval(source) {
			t.Errorf("missed eval in %q", source)
		}
	}
}

func TestPolicyScriptDeadlineAndFunctionGuard(t *testing.T) {
	for _, tc := range []struct{ source, err string }{
		{"while (true) {}", "policy script exceeded execution time"},
		{"var body=String(ctx.getRequestContextAttribute('code'));try { Function(body)() } catch(e) { ctx.setResult(true) }", "dynamically compiled policy code is unsupported"},
	} {
		p, err := compileScript("guard", tc.source)
		if err != nil {
			t.Fatal(err)
		}
		if v, _, err := runProgram(p, model.AccessRequest{}, false); v != nil || err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Fatalf("%q: %v, %v", tc.source, v, err)
		}
	}
}

func FuzzPolicyScriptDiagnostics(f *testing.F) {
	for _, s := range []string{"", "eval(", "function eval(", "var x=; eval(", "function f({eval:e}){", "class C{ eval(", "({method(){return this.eval()}})", "(() =>", "try { } catch(", "var a=; 'eval'"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, script string) {
		UsesDisabledEval(script)
		UsesPotentialDisabledEval(script)
	})
}
