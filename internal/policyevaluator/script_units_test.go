package policyevaluator

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/model"
)

func TestScriptPrincipalTemplateUnits(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/requestscripts/principal-units/templates.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Names     [][]uint16
		Templates []string
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, source := range fixture.Templates {
		template, err := compileLegacyTemplate(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, units := range fixture.Names {
			user := jtext.FromUnits(units)
			req := model.AccessRequest{User: user, UserGroups: []string{user}, UserRoles: []string{user}}
			out, err := template.resolve(req)
			if err != nil || !slices.Equal(jtext.Units(out), units) {
				t.Errorf("%s %x returned %x, %v", source, units, jtext.Units(out), err)
			}
		}
	}
}

func TestScriptJSONPreservesUTF16(t *testing.T) {
	vm := goja.New()
	const parsed = `JSON.parse('"\\ud800"').charCodeAt(0)`
	verify := func(source string, want any) {
		t.Helper()
		got, err := vm.RunString(source)
		if err != nil || got.Export() != want {
			t.Fatalf("%s returned %v, %v, want %v", source, got, err, want)
		}
	}
	// Goja without the host codec follows its unchanged standard Go decoder.
	verify(parsed, int64(0xfffd))
	installScriptJSONCodec(vm)
	verify(parsed, int64(0xd800))
	verify(`JSON.parse('"\\ud800\\udc00"').codePointAt(0)`, int64(0x10000))
	verify(`JSON.parse('"\\\\ud800"') === '\\ud800'`, true)
	verify(`JSON.parse('"\\ufdd0\\ue000"') === '\ufdd0\ue000'`, true)
	verify(`JSON.parse('{"\\ud800":3,"\\ud801":5,"\\ufffd":7,"\\ufdd0\\ue000":9}',function(k,v){
		if(k==='\ud800')return v+1;if(k==='\ud801')return undefined;return v
	})['\ud800']`, int64(4))
	verify(`var o=JSON.parse('{"\\ud800":1,"\\ufffd":2,"\\ufdd0\\ue000":3,"\\ud800":4,"__proto__":6}');
		o['\ud800']===4 && o['\ufffd']===2 && o['\ufdd0\ue000']===3 && o.__proto__===6`, true)
	verify(`try { JSON.parse('"\\'+'\ud800'+'"');false } catch(e){e.name==='SyntaxError'}`, true)
	verify(`try { JSON.parse('\ud800');false } catch(e){e.name==='SyntaxError'}`, true)
	verify(`JSON.parse('"'+'\ud800'+'"').charCodeAt(0)`, int64(0xd800))
	vm.SetJSONParseStringCodec(nil)
	verify(parsed, int64(0xfffd))
}
