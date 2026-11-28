package scriptcheck

import "github.com/dop251/goja/ast"

// RuntimeStringIdentity identifies comparisons that can involve a local alias.
// The VM can distinguish one returned wrapper from two different values. Two
// independent Java objects containing equal text require separate provenance.
func RuntimeStringIdentity(expr *ast.BinaryExpression) bool {
	_, left := expr.Left.(*ast.Identifier)
	_, right := expr.Right.(*ast.Identifier)
	if left || right {
		return true
	}
	a, aok := stableStringRead(expr.Left)
	b, bok := stableStringRead(expr.Right)
	return aok && bok && (a == b || a == "getUser" && b == "getAction" || a == "getAction" && b == "getUser")
}

// The same request field retains its Java String reference. This does not infer
// identity between different fields merely because their texts are equal.
func stableStringRead(expr ast.Expression) (string, bool) {
	call, ok := expr.(*ast.CallExpression)
	if !ok {
		return "", false
	}
	member, ok := call.Callee.(*ast.DotExpression)
	if !ok {
		return "", false
	}
	receiver, ok := member.Left.(*ast.Identifier)
	if !ok || receiver.Name.String() != "ctx" {
		return "", false
	}
	name := member.Identifier.Name.String()
	switch name {
	case "getUser", "getAction", "getClientType", "getClientIPAddress", "getSessionId", "getRequestData", "getCurrentTagType":
		return name, len(call.ArgumentList) == 0
	case "getRequestContextAttribute":
		if len(call.ArgumentList) != 1 {
			return "", false
		}
		key, ok := call.ArgumentList[0].(*ast.StringLiteral)
		if !ok {
			return "", false
		}
		return name + "\x00" + key.Value.String(), true
	}
	return "", false
}
