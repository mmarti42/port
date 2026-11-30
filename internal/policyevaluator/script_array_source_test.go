package policyevaluator

import (
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestArraySourceDataBoundary(t *testing.T) {
	for _, source := range []string{
		"try{[{id:1}].toSource()}catch(e){true}",
		"var a=[1];a.toSource=function(){return 'custom'};try{[a].toSource()}catch(e){true}",
		"try{Array.prototype.toSource.call({0:1,length:1})}catch(e){true}",
		"try{[ctx.getUserGroups()].toSource()}catch(e){true}",
		"try{Array.prototype.toSource.call(ctx.getUserGroups().toArray())}catch(e){true}",
	} {
		p, err := compileScript("array data", source)
		if err != nil {
			t.Fatal(err)
		}
		value, _, err := runProgram(p, model.AccessRequest{User: "alice"}, false)
		if value != nil || err == nil || !strings.Contains(err.Error(), "unsupported Ranger Rhino Array.prototype.toSource") {
			t.Errorf("%s: value=%v error=%v", source, value, err)
		}
	}
}
