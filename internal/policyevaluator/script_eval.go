package policyevaluator

import (
	"errors"
	"strings"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/file"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
)

// ErrEvalDisabled signals an explicit authorization denial from a policy script.
var ErrEvalDisabled = errors.New("JavaScript eval is disabled")

// UsesDisabledEval checks the prepared Ranger script, including nested functions
// and branches that will not be executed for a particular request.
func UsesDisabledEval(source string) bool {
	_, disabled, _ := parsePolicyScript("policy", PrepareScript(source))
	return disabled
}

// UsesPotentialDisabledEval marks scripts that can obtain the global object.
// Callers can evaluate such a policy for the actual request before a competing
// grant. This classification alone never denies authorization.
func UsesPotentialDisabledEval(source string) bool {
	source = PrepareScript(source)
	if !strings.Contains(source, "globalThis") && !strings.Contains(source, "this") && !strings.Contains(source, "\\u") {
		return false
	}
	tree, err := parser.ParseFile(nil, "policy", source, 0, parser.WithDisableSourceMaps, parser.WithRhinoExpressionClosures, parser.WithRhinoForEach)
	if err != nil || len(tree.Body) == 0 {
		return false
	}
	a, nodes := evalScopes(tree)
	for _, node := range nodes {
		if a.ignored[node] {
			continue
		}
		switch x := node.(type) {
		case *ast.ThisExpression:
			return true
		case *ast.Identifier:
			if x.Name.String() == "globalThis" && a.binding("globalThis", x.Idx) == nil {
				return true
			}
		case *ast.PropertyShort:
			if x.Name.Name.String() == "globalThis" && a.binding("globalThis", x.Name.Idx) == nil {
				return true
			}
		}
	}
	return false
}

func parsePolicyScript(name, source string) (*ast.Program, bool, error) {
	var discardedEval bool
	recovery := parser.WithRecoveryTokens(func(discarded []parser.RecoveryToken, end file.Idx) {
		if discardedEval {
			return
		}
		for len(discarded) > 0 {
			i := 0
			for i < len(discarded) && discarded[i].Kind != token.SEMICOLON {
				i++
			}
			if i > 0 {
				stop := end
				if i < len(discarded) {
					stop = discarded[i].Offset
				}
				start := int(discarded[0].Offset) - 1
				fragment := source[start : int(stop)-1]
				tree, err := parser.ParseFile(nil, "recovered", fragment, 0, parser.WithDisableSourceMaps, parser.WithRhinoExpressionClosures, parser.WithRhinoForEach)
				if err == nil {
					discardedEval = discardedEval || referencesEval(tree)
				} else if skippedEval(discarded[:i]) {
					// Synchronization can stop at a return inside an object
					// method. A complete trailing statement restores its scope.
					trailing, trailingErr := parser.ParseFile(nil, "trailing", source[start:], 0, parser.WithDisableSourceMaps, parser.WithRhinoExpressionClosures, parser.WithRhinoForEach)
					discardedEval = trailingErr != nil || referencesEval(trailing)
				}
			}
			if i == len(discarded) {
				break
			}
			discarded = discarded[i+1:]
		}
	})
	tree, err := parser.ParseFile(nil, name, source, 0, parser.WithDisableSourceMaps, parser.WithRhinoExpressionClosures, parser.WithRhinoForEach, recovery)
	return tree, discardedEval || tree != nil && referencesEval(tree), err
}

// A failed statement can contain several unrelated syntax errors. Check only
// actual identifier/property tokens emitted by the native parser in that case.
func skippedEval(tokens []parser.RecoveryToken) bool {
	global := func(t parser.RecoveryToken) bool {
		return t.Kind == token.THIS || t.Kind == token.IDENTIFIER && t.Value == "globalThis"
	}
	for i, t := range tokens {
		if t.Kind == token.IDENTIFIER && t.Value == "eval" {
			if i+1 < len(tokens) && tokens[i+1].Kind == token.COLON {
				continue
			}
			if i > 0 && (tokens[i-1].Kind == token.PERIOD || tokens[i-1].Kind == token.QUESTION_DOT) {
				if i < 2 || !global(tokens[i-2]) {
					continue
				}
			}
			return true
		}
		if global(t) && i+2 < len(tokens) {
			j := i + 1
			if tokens[j].Kind == token.QUESTION_DOT {
				j++
			}
			if j+1 < len(tokens) && tokens[j].Kind == token.LEFT_BRACKET && tokens[j+1].Kind == token.STRING && tokens[j+1].Value == "eval" {
				return true
			}
		}
	}
	return false
}

func (state *scriptRuntime) disableEval() error {
	vm := state.vm
	block := func() error {
		state.evalDisabled = true
		vm.Interrupt(ErrEvalDisabled)
		return ErrEvalDisabled
	}
	// The VM hook protects any previously captured native function. Guard the
	// global property itself as well: computed lookups and non-string arguments
	// must also deny, even when the script never calls the value it reads.
	vm.SetEvalGuard(func(goja.String, bool, *ast.Program) error { return block() })
	getter := vm.ToValue(func(goja.FunctionCall) goja.Value {
		block()
		panic(vm.NewTypeError(ErrEvalDisabled.Error()))
	})
	return vm.GlobalObject().DefineAccessorProperty("eval", getter, nil, goja.FLAG_FALSE, goja.FLAG_FALSE)
}
