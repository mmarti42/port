package policyevaluator

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/rhino"
	"github.com/mmarti42/port/internal/scriptcheck"
)

func TestRhinoSyntaxMessageForms(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/requestscripts/function-locale-messages/forms.json")
	if err != nil {
		t.Fatal(err)
	}
	var forms []struct {
		Body       string
		Line       int
		En, Fr, Zh string
	}
	if err := json.Unmarshal(raw, &forms); err != nil || len(forms) != 21 {
		t.Fatalf("forms=%d, %v", len(forms), err)
	}
	for _, row := range forms {
		for _, tc := range []struct {
			locale rhino.MessageLocale
			text   string
		}{{rhino.English, row.En}, {rhino.French, row.Fr}, {rhino.ChineseCN, row.Zh}} {
			body, _ := json.Marshal(row.Body)
			txt, _ := json.Marshal(tc.text)
			src := fmt.Sprintf("try{Function(%s);false}catch(e){%s===e.message && e.lineNumber===%d}", body, txt, row.Line)
			if err := scriptcheck.New(false).ValidateStatic("condition", src, true); err != nil {
				t.Fatalf("%q: %v", row.Body, err)
			}
			p, err := compileScopedScript("condition", src, true, tc.locale)
			if err != nil {
				t.Fatal(err)
			}
			got, _, err := runProgram(p, model.AccessRequest{}, false)
			if err != nil || got == nil || !got.ToBoolean() {
				t.Fatalf("%q: want %q at %d, got %v (%v)", row.Body, tc.text, row.Line, got, err)
			}
		}
	}
}

func TestUnprovedSyntaxMessage(t *testing.T) {
	for _, src := range []string{
		"try{Function('return 1 + ;');false}catch(e){e.message==='syntax error'}",
		"try{Function('return /* comment */ )');false}catch(e){e.message==='syntax error'}",
		"try{Function('return )');false}catch(e){delete e.message}",
		"try{Function('return )');false}catch(e){e.message.length>0}",
		"try{Function('return )');false}catch(e){e.message=e.name}",
	} {
		if err := scriptcheck.New(false).ValidateStatic("condition", src, true); err == nil {
			t.Fatalf("unproved message read in %s", src)
		}
	}
	const valid = "try{Function('return )');false}catch(e){e.message==='syntax error'}"
	if _, err := compileScopedScript("condition", valid, true, rhino.MessageLocale(255)); err == nil {
		t.Fatal("unknown locale produced a decision")
	}
}
