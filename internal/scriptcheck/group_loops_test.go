package scriptcheck

import (
	"fmt"
	"testing"

	"github.com/dop251/goja"
)

func TestOrdinaryIterationIsSpecificToUserGroups(t *testing.T) {
	for _, operator := range []string{"in", "of"} {
		for _, source := range []string{"ctx.getUserRoles()", "ctx.getResourceZones()", "ctx.getAllTagTypes()", "ctx.getAttributeNames('USER')"} {
			script := fmt.Sprintf("var n=0;for(var x %s %s)n++;n===0", operator, source)
			if _, err := New(true).Parse("other-host", script, true); err == nil {
				t.Fatalf("accepted unproved host iteration %s", script)
			}
		}
		for _, source := range []string{"ctx.getUserGroups()", "ctx.getUserGroups().toArray()"} {
			script := fmt.Sprintf("var n=0;for(var x %s %s)n++;n>=0", operator, source)
			if _, err := New(true).Parse("group-host", script, true); err != nil {
				t.Fatalf("%s: %v", script, err)
			}
		}
	}
}

func TestGroupLoopScopeDoesNotChangeStandardGoja(t *testing.T) {
	vm := goja.New()
	value, err := vm.RunString("var a=[];for(let k in {a:1,b:2})a.push(function(){return k});a.map(function(f){return f()}).join('')")
	if err != nil || value.String() != "ab" {
		t.Fatalf("standard JS lexical iteration changed: %v, %v", value, err)
	}
	value, err = vm.RunString("var a=[];for(let k of ['a','b'])a.push(function(){return k});a.map(function(f){return f()}).join('')")
	if err != nil || value.String() != "ab" {
		t.Fatalf("standard JS iterable scopes changed: %v, %v", value, err)
	}
}
