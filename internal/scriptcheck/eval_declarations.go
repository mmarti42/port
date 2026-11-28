package scriptcheck

import (
	"fmt"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
)

func strictDirective(body []ast.Statement) bool {
	for _, stmt := range body {
		expr, ok := stmt.(*ast.ExpressionStatement)
		if !ok {
			break
		}
		literal, ok := expr.Expression.(*ast.StringLiteral)
		if !ok {
			break
		}
		if literal.Literal == `"use strict"` || literal.Literal == "'use strict'" {
			return true
		}
	}
	return false
}

func (s *scriptScope) markVar(name string) {
	if s.varNames == nil {
		s.varNames = make(map[string]bool)
	}
	s.varNames[name] = true
}

// Rhino and ECMAScript share a variable environment for direct eval inside
// an ordinary sloppy function. Strict eval, global JSR-223 bindings and
// functions declared inside a control block have different release behavior.
func (inner *scriptCheck) prepareEvalDeclarations(p *ast.Program, caller scriptCheck) ([]*ast.Identifier, error) {
	var names []*ast.Identifier
	var hasFunction bool
	for _, stmt := range p.Body {
		switch decl := stmt.(type) {
		case *ast.FunctionDeclaration:
			hasFunction = true
			names = append(names, decl.Function.Name)
		case *ast.VariableStatement:
			for _, binding := range decl.List {
				name, ok := binding.Target.(*ast.Identifier)
				if !ok {
					return nil, fmt.Errorf("var declarations in direct eval require a simple name")
				}
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	if !caller.inFunction || !caller.ordinaryFunction || caller.evalTop || caller.runtimeSource {
		return nil, fmt.Errorf("var declarations and function declarations in direct eval require a literal in an ordinary caller function")
	}
	if inner.strict && hasFunction {
		return nil, fmt.Errorf("strict eval function declarations require Rhino's enclosing activation")
	}
	inner.evalDecls = make(map[*ast.Identifier]bool, len(names))
	inner.scope.function = true
	for _, id := range names {
		name := id.Name.String()
		if name == "arguments" || name == "eval" {
			return nil, fmt.Errorf("eval declaration shadows %q", name)
		}
		if _, err := (scriptCheck{scope: newScriptScope(nil), haveRoles: true}).expression(id); err == nil || name == "ctx" {
			return nil, fmt.Errorf("eval declaration shadows Ranger or ECMAScript binding %q", name)
		}
		initial := null
		for scope := caller.scope; scope != nil; scope = scope.parent {
			if _, exists := scope.vars[name]; exists && !scope.varNames[name] {
				return nil, fmt.Errorf("eval declaration conflicts with caller lexical binding %q", name)
			}
			if scope.function {
				if k, ok := scope.vars[name]; ok {
					initial = k
				}
				if inner.strict && !scope.varNames[name] {
					return nil, fmt.Errorf("strict eval var declarations require an existing caller variable or parameter %q", name)
				}
				break
			}
		}
		inner.evalDecls[id] = true
		inner.scope.vars[name] = initial
	}
	return names, nil
}

// Rhino binds a strict eval var to the caller. For a proven existing local,
// preserve Goja's strict execution and direct the initializer to that local.
// Keeping a var statement also preserves its empty completion. The synthetic
// binding is private to strict eval and is not a JavaScript identifier.
func assignExistingStrictVars(p *ast.Program) {
	for _, stmt := range p.Body {
		decl, ok := stmt.(*ast.VariableStatement)
		if !ok {
			continue
		}
		for _, binding := range decl.List {
			name := binding.Target.(*ast.Identifier)
			if binding.Initializer != nil {
				binding.Initializer = &ast.AssignExpression{Left: name, Operator: token.ASSIGN, Right: binding.Initializer}
			}
			binding.Target = &ast.Identifier{Name: "\x00RangerEvalVar", Idx: name.Idx}
		}
	}
}

func (c scriptCheck) recordEvalDeclarations(call *ast.CallExpression, inner scriptCheck, names []*ast.Identifier) error {
	if len(names) == 0 {
		return nil
	}
	frame := c.scope
	for !frame.function {
		frame = frame.parent
	}
	for _, id := range names {
		name := id.Name.String()
		kind := inner.scope.vars[name]
		if !c.portable(kind) {
			return fmt.Errorf("convert the eval declaration %q to a JavaScript value", name)
		}
		if previous, found := frame.vars[name]; found {
			var err error
			kind, err = joined(previous, kind)
			if err != nil {
				return fmt.Errorf("eval declaration %q: %w", name, err)
			}
		} else if call != c.exportSite {
			// Following code may run even when this eval did not execute.
			// Do not mark an optional new name as a trusted lexical binding.
			continue
		}
		frame.vars[name] = kind
		frame.markVar(name)
	}
	return nil
}
