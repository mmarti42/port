package policyevaluator

import (
	"strings"
	"sync"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestRuntimeEvalUsesScriptDeadline(t *testing.T) {
	for _, source := range []string{
		"eval(String(ctx.getRequestData()))",
		"eval(String(ctx.getRequestData()), 1, 2)",
		"function wait(){while(true){}}; eval('true', wait())",
	} {
		t.Run(source, func(t *testing.T) {
			p, err := compileScript("deadline", source)
			if err != nil {
				t.Fatal(err)
			}
			v, _, err := runProgram(p, model.AccessRequest{RequestData: "while(true){}"}, false)
			if err == nil || !strings.Contains(err.Error(), "policy script exceeded execution time") || v != nil {
				t.Fatalf("expected the configured script deadline, got %v, %v", v, err)
			}
		})
	}
}

func TestRuntimeEvalRequestIsolation(t *testing.T) {
	p, err := compileScript("shared", "function f(name){return eval(String(ctx.getRequestData()));} f('staff')")
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for i := 0; i < 12; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for j := 0; j < 30; j++ {
				req := model.AccessRequest{RequestData: "ctx.isInGroup(name)"}
				if j%2 == 0 {
					req.UserGroups = []string{"staff"}
				}
				v, _, err := runProgram(p, req, false)
				if err != nil || v == nil || v.ToBoolean() != (j%2 == 0) {
					t.Errorf("request %d returned %v, %v", j, v, err)
					return
				}
			}
		}()
	}
	group.Wait()
}
