package scriptcheck

import "github.com/dop251/goja/ast"

// Mark ordinary JS object methods whose one argument is observed only via
// String(arg). Leave methods which inspect or store a Java wrapper, capture
// arguments, or call arbitrary code to the existing host diagnostic.
func AnnotateStringMethods(p *ast.Program) bool {
	found := false
	Walk(p, func(n ast.Node) {
		prop, ok := n.(*ast.PropertyKeyed)
		if !ok || prop.Computed || (prop.Kind != ast.PropertyKindValue && prop.Kind != ast.PropertyKindMethod) {
			return
		}
		key, ok := prop.Key.(*ast.StringLiteral)
		if !ok || key.Value != "equals" {
			return
		}
		fn, ok := prop.Value.(*ast.FunctionLiteral)
		if !ok || fn.Async || fn.Generator || fn.ParameterList.Rest != nil || len(fn.ParameterList.List) != 1 || len(fn.Body.List) != 1 {
			return
		}
		param := fn.ParameterList.List[0]
		id, ok := param.Target.(*ast.Identifier)
		ret, returns := fn.Body.List[0].(*ast.ReturnStatement)
		if ok && returns && param.Initializer == nil && checkedStringExpression(ret.Argument, id) {
			fn.AcceptsHostString = true
			found = true
		}
	})
	if found {
		// Validation and execution parse their own trees. Mark each candidate
		// call on either tree. The VM examines the actual argument and receiver.
		Walk(p, func(n ast.Node) {
			call, ok := n.(*ast.CallExpression)
			if !ok || len(call.ArgumentList) != 1 {
				return
			}
			member, ok := call.Callee.(*ast.DotExpression)
			call.CheckHostStringMethod = ok && member.Identifier.Name == "equals"
		})
	}
	return found
}

func checkedStringExpression(expr ast.Expression, param *ast.Identifier) bool {
	switch e := expr.(type) {
	case *ast.StringLiteral, *ast.BooleanLiteral, *ast.NumberLiteral, *ast.NullLiteral:
		return true
	case *ast.BinaryExpression:
		return checkedStringExpression(e.Left, param) && checkedStringExpression(e.Right, param)
	case *ast.UnaryExpression:
		return checkedStringExpression(e.Operand, param)
	case *ast.ConditionalExpression:
		return checkedStringExpression(e.Test, param) && checkedStringExpression(e.Consequent, param) && checkedStringExpression(e.Alternate, param)
	case *ast.CallExpression:
		callee, ok := e.Callee.(*ast.Identifier)
		if !ok || callee.Name != "String" || len(e.ArgumentList) != 1 {
			return false
		}
		arg, ok := e.ArgumentList[0].(*ast.Identifier)
		return ok && arg.Name == param.Name
	}
	return false
}
