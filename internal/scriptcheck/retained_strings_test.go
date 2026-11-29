package scriptcheck

import (
	"strings"
	"testing"
)

func TestRetainedStringContainersDoNotEscape(t *testing.T) {
	for _, script := range []string{
		"function f(){const a=[ctx.getUser()]; return a};f()",
		"function f(){const a=[ctx.getUser()]; return a.includes('alice')};f()",
		"function f(){const a=[ctx.getUser()]; return a[0].toString()==='alice'};f()",
		"function f(i){const a=[ctx.getUser()]; return a[i]===ctx.getUser()};f(0)",
		"function f(){const a=[ctx.getUserGroups()]; return a[0]===ctx.getUserGroups()};f()",
		"function f(){const a=[ctx.getUser()]; a[0]='alice';return a[0]===ctx.getUser()};f()",
		"function f(){const a={entry:ctx.getUser()};return a.absent===ctx.getUser()};f()",
		`function f(){const a={'\ud800':ctx.getUser()};return a['\ufffd']===ctx.getUser()};f()`,
		"function f(){const a={entry:ctx.getUser()};return consume(a.entry)};function consume(s){return Boolean(s)};f()",
		"var a=[ctx.getUser()];a[0]===ctx.getUser()",
	} {
		if _, err := New(true).Parse("guard", script, true); err == nil || !strings.Contains(err.Error(), "convert Java host values before storing") {
			t.Errorf("expected host storage diagnostic for %q, got %v", script, err)
		}
	}
}
