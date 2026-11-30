package policyevaluator

import (
	"testing"

	"github.com/mmarti42/port/internal/scriptcheck"
)

func TestFunctionSyntaxLocationBoundaries(t *testing.T) {
	const eight = "try{Function('return ; );];);];);];);]');false}catch(e){e.lineNumber===1}"
	if err := scriptcheck.New(false).ValidateStatic("policy", eight, true); err != nil {
		t.Fatalf("eight independent delimiters: %v", err)
	}
	for _, source := range []string{
		"try{Function('return )');false}catch(e){++e.lineNumber===2}",
		"try{Function('return )');false}catch(e){delete e.lineNumber}",
		"try{Function('return )');false}catch(e){e.lineNumber.toString()}",
		"try{Function('return )');false}catch(e){e.lineNumber=4}",
		"try{Function('return )');false}catch(e){e.fileName==='policy'}",
		"try{Function('return (1 + ]) ; ]');false}catch(e){e.message==='syntax error'}",
		"try{Function(\"'use strict'; 02;\\n)\");false}catch(e){e.lineNumber===2}",
		"try{Function('1.25;\\n)');false}catch(e){e.lineNumber===2}",
		"try{Function('return ; ) ; ctx.getUser() ; ]');false}catch(e){e.name==='SyntaxError'}",
		"try{Function('return ; ) ]');false}catch(e){e.lineNumber===1}",
		"try{Function('return ; );];);];);];);];)');false}catch(e){e.name==='SyntaxError'}",
	} {
		if err := scriptcheck.New(false).ValidateStatic("policy", source, true); err == nil {
			t.Errorf("accepted an unchecked syntax observation: %s", source)
		}
	}
}
