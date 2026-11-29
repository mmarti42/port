package policyevaluator

import (
	"errors"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestActualJSStringMethodAndEvalBoundary(t *testing.T) {
	for _, row := range []struct{ source, failure string }{
		{"var a={equals:function(x){return String(x)==='alice'}};a.equals(ctx.getUser())", ""},
		{"var a={equals:function(x){return String(x)==='alice'}};a.equals=function(x){return true};a.equals(ctx.getUser())", "verified JavaScript method"},
		{"var a={equals:function(x){return String(x)==='alice'}};a.equals=Boolean;try{a.equals(ctx.getUser())}catch(e){true}", "verified JavaScript method"},
		{"var a={equals:function(x){return String(x)==='alice'}};a.equals=Boolean;a.equals('alice')", ""},
		{"var a={equals:function(x){return String(x)==='alice'}};ctx.getUser().equals(ctx.getUser())", ""},
		{"function f(ctx){return ctx.getUser()};f({getUser:function(){return eval('true')}})", "eval"},
	} {
		p, err := compileScript("method policy", row.source)
		if err != nil {
			t.Fatal(err)
		}
		value, _, err := runProgram(p, model.AccessRequest{User: "alice"}, false)
		switch row.failure {
		case "eval":
			if !errors.Is(err, ErrEvalDisabled) {
				t.Fatalf("expected eval restriction, got %v", err)
			}
		case "":
			if err != nil || value == nil || !value.ToBoolean() {
				t.Fatalf("%s: value=%v error=%v", row.source, value, err)
			}
		default:
			if err == nil || !strings.Contains(err.Error(), row.failure) {
				t.Fatalf("%s: expected %q, got %v", row.source, row.failure, err)
			}
		}
	}
}
