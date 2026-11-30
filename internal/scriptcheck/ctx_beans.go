package scriptcheck

import "github.com/dop251/goja/ast"

// ContextBeanGetter lists read-only JavaBean properties measured on
// RangerRequestScriptEvaluator. Both spelling forms use the same Java getter.
func ContextBeanGetter(key string) string {
	switch key {
	case "user":
		return "getUser"
	case "action":
		return "getAction"
	case "sessionId":
		return "getSessionId"
	case "clientIPAddress":
		return "getClientIPAddress"
	case "resource":
		return "getResource"
	case "userGroups":
		return "getUserGroups"
	}
	return ""
}

// A literal lookup can be recognized without evaluating a computed key.
// Callers establish that the request script's global ctx is in scope.
func ctxLiteralMember(expr ast.Expression) (string, bool) {
	var receiver ast.Expression
	var key string
	switch member := expr.(type) {
	case *ast.DotExpression:
		receiver, key = member.Left, member.Identifier.Name.String()
	case *ast.BracketExpression:
		literal, ok := member.Member.(*ast.StringLiteral)
		if !ok {
			return "", false
		}
		receiver, key = member.Left, literal.Value.String()
	default:
		return "", false
	}
	id, ok := receiver.(*ast.Identifier)
	return key, ok && id.Name.String() == "ctx"
}

// Only typeof is admitted on these method references. Calling a method
// still checks the method's signature and the required snapshot inputs.
func observableCtxMethod(key string) bool {
	switch key {
	case "getUser", "getAction", "getSessionId", "getClientIPAddress", "getResource", "getUserGroups",
		"getClientType", "getRequestData", "getRequestContextAttribute", "getResult", "getAccessTime",
		"getResourceZone", "getResourceZones", "getUserRoles":
		return true
	}
	return scriptLogMethod(key)
}
