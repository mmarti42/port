package scriptcheck

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestRangerContextMemberInventory(t *testing.T) {
	members := strings.Join(slices.Sorted(maps.Keys(rangerContextMembers())), " ") + "\n"
	const observed = "8513c0c93285607577b7c2782bc145595d7ad16e8db105543b1bb26dd9d30345"
	if fmt.Sprintf("%x", sha256.Sum256([]byte(members))) != observed {
		t.Fatal("ctx members differ from the pinned DirectEvalOracle inventory")
	}
	for _, source := range []string{
		"if(false) ctx.logInfo('checked'); true",
		"true || ctx.getClass()",
		"ctx.notARangerMethod(ctx.logWarn('argument'))",
		"ctx.logInfo('checked');var n=;",
		"ctx.missing();if(false)ctx.evaluateConditionScript('true')",
		"typeof ctx.class",
	} {
		if err := New(true).ValidateStatic("policy", source, true); err == nil {
			t.Errorf("unimplemented Ranger binding accepted: %s", source)
		}
	}
}
