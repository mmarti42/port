package scriptcheck

import "testing"

func TestContextBeansKeepReadOnlyContract(t *testing.T) {
	for _, source := range []string{
		"ctx.user='alice'",
		"ctx['action']='query'",
		"var f=ctx.getUser; f()",
		"var field='user'; ctx[field]",
	} {
		if _, err := New(true).Parse("ctx-bean", source, true); err == nil {
			t.Errorf("accepted use outside the read-only contract: %s", source)
		}
	}
}
