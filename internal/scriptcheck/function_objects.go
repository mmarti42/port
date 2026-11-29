package scriptcheck

import (
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
)

// A pure condition can use its ordinary JavaScript functions and objects,
// including branches, calls and closures. The normal checker still validates
// the entire script. This pass rules out host values and reflection on
// function metadata outside the shared Rhino/Goja profile.
func pureFunctionObjects(tree *ast.Program, sources StaticFunctionSources) map[ast.Expression]ClosedValue {
	sites := map[ast.Expression]ClosedValue{}
	allowed := map[*ast.Identifier]bool{}
	pure := true
	Walk(tree, func(node ast.Node) {
		if !pure {
			return
		}
		switch n := node.(type) {
		case *ast.CallExpression, *ast.NewExpression:
			expr := node.(ast.Expression)
			if slot, body := sources.checked(expr); body != nil {
				// The two engines pass different implicit and explicit this
				// values. Receiver-sensitive functions retain the direct profile.
				Walk(body, func(inner ast.Node) {
					if _, ok := inner.(*ast.ThisExpression); ok {
						pure = false
					}
				})
				allowed[(*slot).(*ast.Identifier)] = true
				sites[expr] = ClosedValue{Slot: slot, Body: body, OrdinaryObject: true}
			}
		case *ast.DotExpression:
			key := n.Identifier.Name.String()
			pure = ordinaryFunctionMember(key)
			if id, ok := n.Left.(*ast.Identifier); ok && id.Name == "Object" && key == "keys" {
				allowed[id] = true
			}
		case *ast.BracketExpression:
			switch key := n.Member.(type) {
			case *ast.NumberLiteral:
			case *ast.StringLiteral:
				pure = ordinaryFunctionMember(key.Value.String())
			default:
				pure = false
			}
		case *ast.BinaryExpression:
			if n.Operator == token.IN {
				pure = false
			}
		case *ast.ThisExpression, *ast.ForInStatement, *ast.WithStatement:
			pure = false
		}
	})
	if !pure || len(sites) == 0 {
		return nil
	}
	Walk(tree, func(node ast.Node) {
		var id *ast.Identifier
		switch n := node.(type) {
		case *ast.Identifier:
			id = n
		case *ast.PropertyShort:
			id = &n.Name
		default:
			return
		}
		if !pure || allowed[id] {
			return
		}
		name := id.Name.String()
		switch name {
		case "undefined", "String", "Number", "Boolean":
			return
		}
		if !IsAbsentGlobal(name) {
			pure = false
		}
	})
	if !pure {
		return nil
	}
	return sites
}

func ordinaryFunctionMember(key string) bool {
	if forbiddenMember(key) {
		return false
	}
	switch key {
	case "arity", "arguments", "caller", "callee", "bind", "prototype",
		"hasOwnProperty", "propertyIsEnumerable", "isPrototypeOf", "toSource", "toLocaleString":
		return false
	}
	return true
}
