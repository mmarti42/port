package policystore

import (
	"errors"
	"fmt"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

// validateConditions checks every branch before publication. Testing for an
// unimplemented JavaScript global with typeof can otherwise silently grant.
func validateConditions(conditions []model.Condition, haveRoles bool, def model.ServiceDef) error {
nextCondition:
	for _, condition := range conditions {
		// RangerScriptConditionEvaluator reads the first value only.
		if len(condition.Values) == 0 || strings.TrimSpace(condition.Values[0]) == "" {
			continue
		}
		source := condition.Values[0]
		for _, decl := range def.PolicyConditions {
			if decl.Name == condition.Type && policyevaluator.IsStandardCondition(decl.Evaluator) {
				continue nextCondition
			}
			if decl.Name == condition.Type && decl.Evaluator == "org.apache.ranger.plugin.conditionevaluator.RangerScriptTemplateConditionEvaluator" {
				source = decl.EvaluatorOptions["scriptTemplate"]
				break
			}
		}
		if err := validateProgram(source, haveRoles, true); err != nil {
			return fmt.Errorf("condition %q: %w", condition.Type, err)
		}
	}
	return nil
}

func validateRequestExpressions(value string, haveRoles bool) error {
	for _, source := range policyevaluator.RequestExpressions(value) {
		if err := validateProgram(source, haveRoles, false); err != nil {
			return fmt.Errorf("request expression %q: %w", source, err)
		}
	}
	return nil
}

func validateResourceExpressions(resources map[string]model.PolicyResource, def model.ServiceDef, haveRoles bool) error {
	for _, field := range def.Resources {
		raw, ok := field.MatcherOptions["replaceReqExpressions"]
		if ok && !strings.EqualFold(raw, "true") {
			continue
		}
		for _, v := range resources[field.Name].Values {
			if err := validateRequestExpressions(v, haveRoles); err != nil {
				return fmt.Errorf("resource %q: %w", field.Name, err)
			}
		}
	}
	return nil
}

func validateProgram(source string, haveRoles, condition bool) error {
	check := scriptCheck{haveRoles: haveRoles, scope: newScriptScope(nil)}
	program, err := parser.ParseFile(nil, "", policyevaluator.PrepareScript(source), 0, parser.WithDisableSourceMaps)
	if err != nil {
		return err
	}
	kind, err := check.statements(program.Body)
	if err != nil {
		return err
	}
	// A condition with a non-boolean completion uses ctx.getResult().
	if !condition && !(portableScalar(kind) || kind == hostText) {
		return errors.New("expected a scalar request expression")
	}
	return nil
}

type scriptCheck struct {
	haveRoles bool
	scope     *scriptScope
}

type valueKind int

const (
	void valueKind = iota
	boolean
	text
	hostText
	number
	attributeMap
	groupMap
	groupAggregate
	multiValueMap
	textList
	null
	requestContext
	requestFields
	javaMap
	javaTagsList
	javaList
	javaSet
	javaDate
	javaTag
	scalar
	localFunction
	scalarList
	caughtError
)

func (c scriptCheck) expression(expr ast.Expression) (valueKind, error) {
	switch node := expr.(type) {
	case *ast.BooleanLiteral:
		return boolean, nil
	case *ast.NumberLiteral:
		return number, nil
	case *ast.NullLiteral:
		return null, nil
	case *ast.ArrayLiteral:
		kind := textList
		for _, item := range node.Value {
			itemKind, err := c.expression(item)
			if err != nil {
				return void, err
			}
			if !portableScalar(itemKind) {
				return void, errors.New("expected scalar array element")
			}
			if itemKind != text {
				kind = scalarList
			}
		}
		return kind, nil
	case *ast.Identifier:
		if kind, ok := c.scope.lookup(node.Name.String()); ok {
			return kind, nil
		}
		switch node.Name.String() {
		case "tag":
			return javaTag, nil
		case "tagAttr":
			return javaMap, nil
		case "undefined":
			return null, nil
		case "_ctx":
			return requestContext, nil
		case "REQ":
			return requestFields, nil
		case "USER", "RES", "TAG":
			return attributeMap, nil
		case "UG", "TAGS":
			return groupMap, nil
		case "UGA":
			return groupAggregate, nil
		case "UGNAMES", "TAGNAMES":
			return textList, nil
		case "URNAMES":
			if !c.haveRoles {
				return void, errors.New("a role snapshot is required for role membership")
			}
			return textList, nil
		}
		return void, fmt.Errorf("unknown Ranger script binding %q", node.Name.String())
	case *ast.DotExpression:
		return c.property(node.Left, node.Identifier.Name.String())
	case *ast.BracketExpression:
		if literal, ok := node.Member.(*ast.StringLiteral); ok {
			if _, err := c.expression(literal); err != nil {
				return void, err
			}
			return c.property(node.Left, literal.Value.String())
		}
		left, err := c.expression(node.Left)
		if err != nil {
			return void, err
		}
		if left != textList && left != scalarList && left != text {
			return void, errors.New("expected a literal attribute name or array index")
		}
		result := text
		if left == scalarList {
			result = scalar
		}
		return result, c.expect(node.Member, number)
	case *ast.StringLiteral:
		return text, nil
	case *ast.CallExpression:
		return c.call(node)
	case *ast.UnaryExpression:
		switch node.Operator {
		case token.NOT:
			_, err := c.expression(node.Operand)
			return boolean, err
		case token.INCREMENT, token.DECREMENT:
			if _, err := c.localTarget(node.Operand); err != nil {
				return void, err
			}
			return number, c.expect(node.Operand, number)
		case token.MINUS, token.PLUS:
			return number, c.expect(node.Operand, number)
		case token.TYPEOF:
			_, err := c.expression(node.Operand)
			return text, err
		}
		return void, fmt.Errorf("unsupported unary operator %s", node.Operator)
	case *ast.BinaryExpression:
		switch node.Operator {
		case token.LOGICAL_AND, token.LOGICAL_OR:
			return c.alternatives(node.Left, node.Right)
		case token.EQUAL, token.NOT_EQUAL, token.STRICT_EQUAL, token.STRICT_NOT_EQUAL:
			left, err := c.expression(node.Left)
			if err != nil {
				return void, err
			}
			if left == void {
				return void, errors.New("cannot compare a void result")
			}
			right, err := c.expression(node.Right)
			if err != nil {
				return void, err
			}
			// Two independent Java host returns may refer to the same interned
			// String. Only the Java object/primitive boundary is portable.
			if left == hostText && right == hostText && (node.Operator == token.STRICT_EQUAL || node.Operator == token.STRICT_NOT_EQUAL) {
				return void, errors.New("comparing identities of two Java string objects is unsupported; use equals")
			}
			if right == void {
				return void, errors.New("cannot compare a void result")
			}
			return boolean, nil
		case token.INSTANCEOF:
			kind, err := c.expression(node.Left)
			if err != nil {
				return void, err
			}
			id, ok := node.Right.(*ast.Identifier)
			if ok && id.Name.String() == "String" && (portableScalar(kind) || kind == hostText) {
				return boolean, nil
			}
			return void, errors.New("unsupported instanceof target")
		case token.LESS, token.LESS_OR_EQUAL, token.GREATER, token.GREATER_OR_EQUAL:
			for _, operand := range []ast.Expression{node.Left, node.Right} {
				k, err := c.expression(operand)
				if err != nil {
					return void, err
				}
				if k != text && k != number && k != scalar {
					return void, errors.New("expected a numeric or text operand")
				}
			}
			return boolean, nil
		case token.PLUS:
			l, err := c.expression(node.Left)
			if err != nil {
				return void, err
			}
			r, err := c.expression(node.Right)
			if err != nil {
				return void, err
			}
			if l == text || r == text {
				return text, nil
			}
			if l == number && r == number {
				return number, nil
			}
			if portableScalar(l) && portableScalar(r) {
				return scalar, nil
			}
			return void, errors.New("expected scalar operands to +")
		case token.MINUS, token.MULTIPLY, token.SLASH, token.REMAINDER:
			if err := c.expect(node.Left, number); err != nil {
				return void, err
			}
			return number, c.expect(node.Right, number)
		default:
			return void, fmt.Errorf("unsupported binary operator %s", node.Operator)
		}
	case *ast.AssignExpression:
		return c.assignment(node)
	case *ast.ConditionalExpression:
		if _, err := c.expression(node.Test); err != nil {
			return void, err
		}
		return c.alternatives(node.Consequent, node.Alternate)
	case *ast.SequenceExpression:
		return c.expressions(node.Sequence)
	case *ast.TemplateLiteral:
		if node.Tag != nil {
			return void, errors.New("tagged templates are unsupported")
		}
		_, err := c.expressions(node.Expressions)
		return text, err
	case *ast.FunctionLiteral:
		if node.Async || node.Generator {
			return void, errors.New("expected synchronous function")
		}
		return localFunction, c.function(node.ParameterList, node.Body, node.Name)
	case *ast.ArrowFunctionLiteral:
		if node.Async {
			return void, errors.New("expected synchronous function")
		}
		return localFunction, c.function(node.ParameterList, node.Body, nil)
	default:
		return void, fmt.Errorf("unsupported expression %T", expr)
	}
}

func (c scriptCheck) property(left ast.Expression, key string) (valueKind, error) {
	if root, ok := left.(*ast.Identifier); ok && root.Name.String() == "ctx" && key == "result" {
		return boolean, nil
	}
	switch key {
	case "constructor", "__proto__", "prototype", "toString", "valueOf", "hasOwnProperty", "__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString":
		return void, fmt.Errorf("unsupported attribute name %q", key)
	}
	parent, err := c.expression(left)
	if err != nil {
		return void, err
	}
	switch parent {
	case javaTag:
		switch key {
		case "type":
			return hostText, nil
		case "attributes":
			return javaMap, nil
		}
	case javaMap:
		return hostText, nil
	case caughtError:
		if key == "name" || key == "message" {
			return text, nil
		}
	case requestContext:
		switch key {
		case "request":
			return requestFields, nil
		case "tags":
			return groupMap, nil
		case "tagNames":
			return textList, nil
		case "tag":
			return attributeMap, nil
		}
	case requestFields:
		switch key {
		case "accessTime":
			return number, nil
		case "userGroups", "forwardedAddresses":
			return textList, nil
		case "userRoles":
			if !c.haveRoles {
				return void, errors.New("a role snapshot is required for role membership")
			}
			return textList, nil
		case "resource", "userAttributes":
			return attributeMap, nil
		case "userGroupAttributes":
			return groupMap, nil
		case "uga":
			return groupAggregate, nil
		case "accessType", "action", "clientIPAddress", "clientType", "clusterName", "clusterType", "remoteIPAddress", "requestData", "resourceMatchingScope", "user":
			return text, nil
		}
	case attributeMap:
		return text, nil
	case groupMap:
		return attributeMap, nil
	case multiValueMap:
		return textList, nil
	case groupAggregate:
		switch key {
		case "sVal":
			return attributeMap, nil
		case "mVal":
			return multiValueMap, nil
		}
	case textList, scalarList, text, scalar:
		if key == "length" {
			return number, nil
		}
	}
	return void, fmt.Errorf("unsupported property %q", key)
}

func (c scriptCheck) expect(expr ast.Expression, want valueKind) error {
	got, err := c.expression(expr)
	if err != nil {
		return err
	}
	if got != want && !(got == scalar && portableScalar(want)) && !(want == text && got == hostText) {
		return errors.New("unsupported operand or argument type")
	}
	return nil
}

func (c scriptCheck) call(call *ast.CallExpression) (valueKind, error) {
	args := call.ArgumentList
	switch call.Callee.(type) {
	case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral:
		if _, err := c.expression(call.Callee); err != nil {
			return void, err
		}
		return c.localCall(args)
	}
	if f, ok := call.Callee.(*ast.Identifier); ok {
		if kind, ok := c.scope.lookup(f.Name.String()); ok {
			if kind != localFunction {
				return void, fmt.Errorf("%s is not a locally declared function", f.Name.String())
			}
			return c.localCall(args)
		}
		if len(args) == 1 {
			for name, kind := range map[string]valueKind{"String": text, "Number": number, "Boolean": boolean} {
				if f.Name.String() == name {
					_, err := c.expression(args[0])
					return kind, err
				}
			}
		}
		if f.Name.String() == "J" && len(args) == 1 {
			_, err := c.expression(args[0])
			return text, err
		}
		return void, fmt.Errorf("unsupported function %q", f.Name.String())
	}
	callee, ok := call.Callee.(*ast.DotExpression)
	if !ok {
		return void, errors.New("indirect function calls are unsupported")
	}
	method := callee.Identifier.Name.String()
	if root, ok := callee.Left.(*ast.Identifier); ok {
		switch root.Name.String() {
		case "ctx":
			return c.hostCall(method, args)
		case "Math":
			min, max := 1, 1
			switch method {
			case "abs", "ceil", "floor", "round", "sqrt", "trunc":
			case "min", "max":
				min, max = 0, -1
			case "pow":
				min, max = 2, 2
			default:
				return void, fmt.Errorf("unsupported Math.%s call", method)
			}
			if len(args) < min || max >= 0 && len(args) > max {
				return void, fmt.Errorf("unexpected arguments to Math.%s", method)
			}
			for _, a := range args {
				if err := c.expect(a, number); err != nil {
					return void, err
				}
			}
			return number, nil
		case "Number":
			if len(args) == 1 && (method == "isFinite" || method == "isNaN" || method == "isInteger") {
				_, err := c.expression(args[0])
				return boolean, err
			}
			return void, fmt.Errorf("unsupported Number.%s call", method)
		case "Object", "Array":
			if len(args) == 1 {
				kind, err := c.expression(args[0])
				if err != nil {
					return void, err
				}
				if root.Name.String() == "Array" && method == "isArray" {
					return boolean, nil
				}
				if root.Name.String() == "Object" && method == "keys" && (kind == attributeMap || kind == groupMap || kind == groupAggregate || kind == multiValueMap || kind == textList) {
					return textList, nil
				}
			}
			return void, fmt.Errorf("unsupported %s.%s call", root.Name.String(), method)
		}
	}
	kind, err := c.expression(callee.Left)
	if err != nil {
		return void, err
	}
	if kind == javaMap || kind == javaList || kind == javaTagsList || kind == javaSet || kind == javaDate || kind == javaTag {
		return c.javaCall(kind, method, args)
	}
	if kind == hostText {
		if method == "length" && len(args) == 0 {
			return number, nil
		}
		if len(args) == 1 {
			switch method {
			case "equals", "equalsIgnoreCase", "contains", "startsWith", "endsWith":
				return boolean, c.expect(args[0], text)
			}
		}
	}
	if kind == text || kind == scalar {
		switch method {
		case "toLowerCase", "toUpperCase", "trim":
			if len(args) == 0 {
				return text, nil
			}
		case "startsWith", "endsWith":
			if len(args) == 1 {
				return boolean, c.expect(args[0], text)
			}
		}
	}
	if len(args) == 1 {
		arg, err := c.expression(args[0])
		if err != nil {
			return void, err
		}
		switch method {
		case "some", "every", "filter", "map", "forEach":
			if (kind == textList || kind == scalarList) && arg == localFunction {
				if method == "filter" {
					return kind, nil
				}
				if method == "map" {
					return scalarList, nil
				}
				if method == "forEach" {
					return void, nil
				}
				return boolean, nil
			}
		case "includes":
			if kind == textList || kind == text || kind == scalarList || kind == scalar {
				return boolean, nil
			}
		case "indexOf":
			if kind == textList || kind == text || kind == scalarList || kind == scalar {
				return number, nil
			}
		case "intersects":
			if kind == textList && (arg == textList || arg == null) {
				return boolean, nil
			}
		case "join":
			if kind == textList && arg == text {
				return text, nil
			}
		case "split":
			if kind == text && arg == text {
				return textList, nil
			}
		}
	}
	return void, fmt.Errorf("unsupported method %q or argument type", method)
}

func (c scriptCheck) javaCall(kind valueKind, method string, args []ast.Expression) (valueKind, error) {
	if len(args) == 0 {
		switch kind {
		case javaList, javaTagsList, javaMap, javaSet:
			switch method {
			case "size":
				return number, nil
			case "isEmpty":
				return boolean, nil
			}
			if kind == javaMap && method == "keySet" {
				return javaSet, nil
			}
			if kind != javaMap && method == "toArray" {
				if kind == javaTagsList {
					return void, errors.New("tag maps require explicit list indexing")
				}
				return textList, nil
			}
		case javaTag:
			switch method {
			case "getType", "getMatchType":
				return hostText, nil
			case "getAttributes":
				return javaMap, nil
			}
		case javaDate:
			if method == "getTime" {
				return number, nil
			}
		}
	}
	if len(args) == 1 {
		arg := args[0]
		switch kind {
		case javaDate:
			switch method {
			case "before", "after", "equals":
				return boolean, c.expect(arg, javaDate)
			case "compareTo":
				return number, c.expect(arg, javaDate)
			}
		case javaList, javaSet:
			if method == "contains" {
				return boolean, c.expect(arg, text)
			}
			if method == "get" && kind == javaList {
				return hostText, c.expect(arg, number)
			}
		case javaTagsList:
			if method == "get" {
				return javaMap, c.expect(arg, number)
			}
		case javaMap:
			switch method {
			case "get":
				return hostText, c.expect(arg, text)
			case "containsKey":
				return boolean, c.expect(arg, text)
			}
		}
	}
	return void, fmt.Errorf("unsupported Java method %q or arguments", method)
}

// Ranger scalar host methods have a fixed arity except for its family of
// CSV formatting methods, which expose the release's Object... parameters.
func (c scriptCheck) hostCall(method string, args []ast.Expression) (valueKind, error) {
	if !c.haveRoles && (method == "isInRole" || method == "isInAnyRole" || method == "getUserRoles" || strings.HasPrefix(method, "urNames")) {
		return void, errors.New("a role snapshot is required for role membership")
	}
	result, min, max := boolean, 0, 0
	switch method {
	case "isAccessedAfter", "isAccessedBefore", "isAccessTimeAfter", "isAccessTimeBefore":
		min, max = 1, 2
	case "isAccessTimeBetween":
		min, max = 2, 3
	case "isInGroup", "isInRole", "hasUserAttr", "hasUgAttr", "hasTag", "hasTagAttr":
		min, max = 1, 1
	case "hasAnyTag", "isInAnyGroup", "isInAnyRole", "isAccessTypeAny", "isAccessTypeDelegatedAdmin", "getResult":
	case "getUser", "getClientIPAddress", "getClientType", "getAction", "getSessionId", "getRequestData", "getCurrentTagType", "getResource", "getResourceZone":
		result = hostText
	case "getUserRoles", "getUserGroups", "getResourceZones", "getAllTagTypes":
		result = javaSet
	case "getAccessTime":
		result = javaDate
	case "getAsDate":
		result, min, max = javaDate, 1, 1
	case "getTagAttributeAsDate":
		result, min, max = javaDate, 2, 2
	case "getCurrentTag":
		result = javaTag
	case "getTagAttributes":
		result, min, max = javaMap, 1, 1
	case "getTagAttributesForAllMatchingTags":
		result, min, max = javaTagsList, 1, 1
	case "getAttributeValueForAllMatchingTags":
		result, min, max = javaList, 2, 2
	case "getAttributeNames":
		result, min, max = javaSet, 1, 1
	case "getRequestContextAttribute":
		result, min, max = hostText, 1, 1
	case "getAttributeValue":
		result, min, max = hostText, 1, 2
	case "setResult":
		if len(args) == 1 {
			return void, c.expect(args[0], boolean)
		}
		return void, errors.New("expected one boolean argument to ctx.setResult")
	default:
		base := strings.TrimSuffix(method, "Q")
		legacy := strings.HasSuffix(base, "Csv")
		base = strings.TrimSuffix(base, "Csv")
		switch base {
		case "tagNames", "tagAttrNames", "ugNames", "ugAttrNames", "urNames", "userAttrNames":
		case "tagAttr", "ugAttr":
			min = 1
		case "userAttr":
			if legacy {
				return void, fmt.Errorf("unsupported ctx method %q", method)
			}
			min = 1
		default:
			return void, fmt.Errorf("unsupported ctx method %q", method)
		}
		result, max = hostText, -1
		if legacy {
			max = min
		}
	}
	if len(args) < min || max >= 0 && len(args) > max {
		return void, fmt.Errorf("unsupported number of arguments to ctx.%s", method)
	}
	for _, expr := range args {
		k, err := c.expression(expr)
		if err != nil {
			return void, err
		}
		if k != text && k != hostText && k != null && k != scalar {
			return void, fmt.Errorf("expected a string or null argument to ctx.%s", method)
		}
	}
	return result, nil
}
