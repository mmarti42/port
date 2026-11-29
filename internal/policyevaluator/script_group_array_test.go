package policyevaluator

import (
	"strings"
	"testing"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

func TestGroupArrayReadOnlyBoundary(t *testing.T) {
	for _, tc := range []struct{ script, reason string }{
		{"groups.toArray([])", "toArray with arguments"},
		{"groups.toArray()[0] = 'different'", "write 0"},
		{"String(groups.toArray())", "Java array identity string"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			vm := goja.New()
			ctx := &scriptContext{vm: vm}
			err := vm.Set("groups", scriptGroupSet(ctx, model.AccessRequest{UserGroups: []string{"staff"}}))
			if err != nil {
				t.Fatal(err)
			}
			_, err = vm.RunString("try {" + tc.script + "} catch(e) {true}")
			if err != nil || ctx.err == nil || !strings.Contains(ctx.err.Error(), tc.reason) {
				t.Fatalf("run %v, host %v, wanted diagnostic %q", err, ctx.err, tc.reason)
			}
		})
	}
}
