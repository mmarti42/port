package scriptcheck

import (
	"fmt"
	"maps"

	"github.com/dop251/goja/ast"
)

// RuntimeSite records what the checker knows about the caller at this exact eval call.
type RuntimeSite struct{ lexical scriptCheck }

func (c *Checker) RuntimeSites() map[*ast.Program]RuntimeSite { return c.sites }

func isErrorConstructor(name string) bool {
	switch name {
	case "Error", "TypeError", "RangeError", "ReferenceError", "SyntaxError", "URIError", "EvalError":
		return true
	}
	return false
}

// A new error may be thrown or inspected for its specified ECMAScript
// name/message. Other uses could expose Rhino-only fields and stack formatting.
func (c scriptCheck) constructedError(expr ast.Expression) ([]ast.Expression, bool) {
	var callee ast.Expression
	var arguments []ast.Expression
	switch e := expr.(type) {
	case *ast.NewExpression:
		callee, arguments = e.Callee, e.ArgumentList
	case *ast.CallExpression:
		callee, arguments = e.Callee, e.ArgumentList
	default:
		return nil, false
	}
	id, ok := callee.(*ast.Identifier)
	return arguments, ok && isErrorConstructor(id.Name.String()) && c.scope.owner(id.Name.String()) == nil
}

func cloneScope(s *scriptScope) *scriptScope {
	if s == nil {
		return nil
	}
	clone := newScriptScope(cloneScope(s.parent))
	clone.function = s.function
	clone.varNames = maps.Clone(s.varNames)
	for n, k := range s.vars {
		clone.vars[n] = k
	}
	return clone
}

// Resolve validates each incoming caller string against its immutable lexical
// snapshot. The Goja VM supplies the current values of these lexical names.
func (s RuntimeSite) Resolve(source string) (*ast.Program, error) {
	c := s.lexical
	c.scope = cloneScope(c.scope)
	c.sites = nil
	c.evalTop = true
	c.runtimeSource = true
	c.caughtValueUse = new(bool)
	check := Checker{c}
	p, err := check.Parse("<eval>", source, true)
	if err == nil {
		for a, b := s.lexical.scope, c.scope; a != nil; a, b = a.parent, b.parent {
			for k, v := range a.vars {
				if v != b.vars[k] {
					return nil, fmt.Errorf("runtime eval changes static kind of %q", k)
				}
			}
		}
	}
	return p, err
}
