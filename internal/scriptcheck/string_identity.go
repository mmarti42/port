package scriptcheck

import (
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/mmarti42/port/internal/model"
)

const contextAttributeGetter = "getRequestContextAttribute\x00"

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
	if !aok || !bok {
		return false
	}
	if a == b {
		return true
	}
	ak, attrA := strings.CutPrefix(a, contextAttributeGetter)
	bk, attrB := strings.CutPrefix(b, contextAttributeGetter)
	if attrA && attrB {
		return model.CallerContextAttribute(ak) && model.CallerContextAttribute(bk)
	}
	if a > b {
		a, b = b, a
	}
	switch a {
	case "getAction":
		return b == "getUser"
	case "getClientType":
		return b == "getUser" || b == "getRequestData" || b == "getRequestContextAttribute\x00clientType"
	case "getRequestContextAttribute\x00requestData":
		return b == "getRequestData"
	}
	return false
}

// The same request field retains its Java String reference. This does not infer
// identity between different fields merely because their texts are equal.
func stableStringRead(expr ast.Expression) (string, bool) {
	if key, ok := ctxLiteralMember(expr); ok {
		getter := ContextBeanGetter(key)
		return getter, getter != "" && getter != "getUserGroups"
	}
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
	case "getUser", "getAction", "getClientType", "getClientIPAddress", "getSessionId", "getRequestData", "getCurrentTagType", "getResource":
		return name, len(call.ArgumentList) == 0
	case "getRequestContextAttribute":
		if len(call.ArgumentList) != 1 {
			return "", false
		}
		key, ok := call.ArgumentList[0].(*ast.StringLiteral)
		if !ok {
			return "", false
		}
		return contextAttributeGetter + key.Value.String(), true
	}
	return "", false
}
