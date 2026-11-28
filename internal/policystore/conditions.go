package policystore

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

// validateConditions checks every branch before publication. Testing for an
// unimplemented JavaScript global with typeof can otherwise silently grant.
func validateConditions(conditions []model.Condition, haveRoles bool, def model.ServiceDef) error {
	for _, condition := range conditions {
		// RangerScriptConditionEvaluator reads the first value only.
		if len(condition.Values) == 0 || strings.TrimSpace(condition.Values[0]) == "" {
			continue
		}
		source := condition.Values[0]
		for _, decl := range def.PolicyConditions {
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
	check := scriptCheck{source: source, haveRoles: haveRoles}
	// JavaScriptEdits rewrites [[...]] in raw source, even inside a quoted
	// group name. Goja alone would evaluate a different condition.
	if strings.Contains(check.source, "[[") && strings.Contains(check.source, "]]") {
		return errors.New("Ranger double-bracket expansion is unsupported")
	}
	program, err := parser.ParseFile(nil, "", check.source, 0, parser.WithDisableSourceMaps)
	if err != nil {
		return err
	}
	for _, statement := range program.Body {
		if _, ok := statement.(*ast.EmptyStatement); ok {
			continue
		}
		expr, ok := statement.(*ast.ExpressionStatement)
		if !ok {
			return fmt.Errorf("unsupported statement %T", statement)
		}
		kind, err := check.expression(expr.Expression)
		if err != nil {
			return err
		}
		if condition && kind != boolean && kind != void {
			return errors.New("expected a boolean expression or ctx.setResult")
		}
		if !condition && kind != boolean && kind != text && kind != hostText && kind != number {
			return errors.New("expected a scalar request expression")
		}
	}
	return nil
}

type scriptCheck struct {
	source    string
	haveRoles bool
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
)

func (c scriptCheck) expression(expr ast.Expression) (valueKind, error) {
	switch node := expr.(type) {
	case *ast.BooleanLiteral:
		return boolean, nil
	case *ast.NumberLiteral:
		return number, nil
	case *ast.Identifier:
		switch node.Name.String() {
		case "USER":
			return attributeMap, nil
		case "UG":
			return groupMap, nil
		case "UGA":
			return groupAggregate, nil
		case "UGNAMES":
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
		if _, ok := node.Member.(*ast.NumberLiteral); ok {
			return text, c.expect(node.Left, textList)
		}
		return void, errors.New("expected a literal attribute name or array index")
	case *ast.StringLiteral:
		// Ranger's MacroProcessor also substitutes names inside quoted text.
		for _, word := range strings.FieldsFunc(node.Literal, func(r rune) bool {
			return r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}) {
			if slices.Contains(rangerMacros, word) {
				return void, fmt.Errorf("Ranger macro %s inside a string literal is unsupported", word)
			}
		}
		return text, nil
	case *ast.CallExpression:
		return c.call(node)
	case *ast.UnaryExpression:
		if node.Operator != token.NOT {
			return void, fmt.Errorf("unsupported unary operator %s", node.Operator)
		}
		return boolean, c.expect(node.Operand, boolean)
	case *ast.BinaryExpression:
		switch node.Operator {
		case token.LOGICAL_AND, token.LOGICAL_OR:
			if err := c.expect(node.Left, boolean); err != nil {
				return void, err
			}
			return boolean, c.expect(node.Right, boolean)
		case token.EQUAL, token.NOT_EQUAL, token.STRICT_EQUAL, token.STRICT_NOT_EQUAL:
			left, err := c.expression(node.Left)
			if err != nil {
				return void, err
			}
			if left == void {
				return void, errors.New("cannot compare a void result")
			}
			// Rhino wraps Java strings, so ctx.getUser() === 'name' differs
			// from a Go string passed to goja. Loose string equality agrees.
			right, err := c.expression(node.Right)
			if err != nil {
				return void, err
			}
			if (left == hostText || right == hostText) && (node.Operator == token.STRICT_EQUAL || node.Operator == token.STRICT_NOT_EQUAL) {
				return void, errors.New("strict string comparison is unsupported")
			}
			if left == hostText {
				left = text
			}
			if right == hostText {
				right = text
			}
			if left != right || left != boolean && left != text && left != number {
				return void, errors.New("unsupported comparison")
			}
			return boolean, nil
		case token.PLUS:
			if err := c.expect(node.Left, text); err != nil {
				return void, err
			}
			return text, c.expect(node.Right, text)
		default:
			return void, fmt.Errorf("unsupported binary operator %s", node.Operator)
		}
	default:
		return void, fmt.Errorf("unsupported expression %T", expr)
	}
}

func (c scriptCheck) property(left ast.Expression, key string) (valueKind, error) {
	switch key {
	case "constructor", "__proto__", "prototype", "toString", "valueOf", "hasOwnProperty", "__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString":
		return void, fmt.Errorf("unsupported attribute name %q", key)
	}
	parent, err := c.expression(left)
	if err != nil {
		return void, err
	}
	switch parent {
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
	case textList:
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
	if got != want && !(want == text && got == hostText) {
		return errors.New("unsupported operand or argument type")
	}
	return nil
}

func (c scriptCheck) call(call *ast.CallExpression) (valueKind, error) {
	var method string
	switch callee := call.Callee.(type) {
	case *ast.Identifier:
		// Ranger expands macros by their literal spelling before JavaScript
		// parsing; an escaped JS identifier is not the same macro.
		name := callee.Name.String()
		start := int(callee.Idx0()) - 1
		if !strings.HasPrefix(c.source[start:], name) {
			return void, errors.New("escaped macro name is unsupported")
		}
		switch name {
		case "IS_IN_ROLE":
			method = "isInRole"
		case "IS_IN_GROUP":
			method = "isInGroup"
		case "HAS_USER_ATTR":
			method = "hasUserAttr"
		case "HAS_UG_ATTR":
			method = "hasUgAttr"
		default:
			return void, fmt.Errorf("unsupported function %q", name)
		}
	case *ast.DotExpression:
		root, ok := callee.Left.(*ast.Identifier)
		method = callee.Identifier.Name.String()
		if !ok || root.Name.String() != "ctx" {
			if err := c.expect(callee.Left, textList); err != nil {
				return void, err
			}
			if len(call.ArgumentList) == 1 && (method == "includes" || method == "join") {
				if err := c.expect(call.ArgumentList[0], text); err != nil {
					return void, err
				}
				if method == "join" {
					return text, nil
				}
				return boolean, nil
			}
			return void, fmt.Errorf("unsupported list method %q", method)
		}
	default:
		return void, errors.New("indirect function calls are unsupported")
	}
	args := call.ArgumentList
	switch method {
	case "isAccessedAfter", "isAccessedBefore", "getAttributeValue":
		if len(args) == 1 || len(args) == 2 {
			for _, arg := range args {
				if err := c.expect(arg, text); err != nil {
					return void, err
				}
			}
			if method == "getAttributeValue" {
				return hostText, nil
			}
			return boolean, nil
		}
	case "getUser", "getResult":
		if len(args) == 0 {
			if method == "getUser" {
				return hostText, nil
			}
			return boolean, nil
		}
	case "isInRole", "isInGroup", "hasUserAttr", "hasUgAttr":
		if method == "isInRole" && !c.haveRoles {
			return void, errors.New("a role snapshot is required for role membership")
		}
		if len(args) == 1 {
			return boolean, c.expect(args[0], text)
		}
	case "setResult":
		if len(args) == 1 {
			return void, c.expect(args[0], boolean)
		}
	default:
		return void, fmt.Errorf("unsupported ctx method %q", method)
	}
	return void, fmt.Errorf("unsupported number of arguments to ctx.%s", method)
}

// RangerRequestScriptEvaluator.getMacrosMap in Apache Ranger 2.9.0.
var rangerMacros = strings.Fields(`
	GET_TAG_NAMES GET_TAG_NAMES_Q GET_TAG_ATTR_NAMES GET_TAG_ATTR_NAMES_Q GET_TAG_ATTR GET_TAG_ATTR_Q
	GET_UG_NAMES GET_UG_NAMES_Q GET_UG_ATTR_NAMES GET_UG_ATTR_NAMES_Q GET_UG_ATTR GET_UG_ATTR_Q
	GET_UR_NAMES GET_UR_NAMES_Q GET_USER_ATTR_NAMES GET_USER_ATTR_NAMES_Q GET_USER_ATTR GET_USER_ATTR_Q
	GET_TAG_ATTR_CSV GET_TAG_ATTR_Q_CSV GET_UG_ATTR_CSV GET_UG_ATTR_Q_CSV
	TAG_ATTR_NAMES_CSV TAG_ATTR_NAMES_Q_CSV TAG_NAMES_CSV TAG_NAMES_Q_CSV UG_ATTR_NAMES_CSV UG_ATTR_NAMES_Q_CSV
	UG_NAMES_CSV UG_NAMES_Q_CSV UR_NAMES_CSV UR_NAMES_Q_CSV USER_ATTR_NAMES_CSV USER_ATTR_NAMES_Q_CSV
	HAS_TAG HAS_ANY_TAG HAS_NO_TAG HAS_USER_ATTR HAS_UG_ATTR HAS_TAG_ATTR
	IS_IN_GROUP IS_IN_ROLE IS_IN_ANY_GROUP IS_IN_ANY_ROLE IS_NOT_IN_ANY_GROUP IS_NOT_IN_ANY_ROLE
	IS_ACCESS_TIME_AFTER IS_ACCESS_TIME_BEFORE IS_ACCESS_TIME_BETWEEN`)
