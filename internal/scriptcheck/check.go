package scriptcheck

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
)

// Checker validates Ranger bindings in a prepared policy script. One checker
// can be reused for a template whose expressions share their lexical environment.
type Checker struct{ scriptCheck }

func New(haveRoles bool) *Checker {
	return &Checker{scriptCheck{haveRoles: haveRoles, scope: newScriptScope(nil), sites: map[*ast.Program]RuntimeSite{}, caughtValueUse: new(bool)}}
}

// Parse validates all branches, including literal direct eval bodies, and
// attaches validated bodies to their specific Goja call sites.
func (c *Checker) Parse(name, source string, condition bool) (*ast.Program, error) {
	p, err := parser.ParseFile(nil, name, source, 0, parser.WithDisableSourceMaps, parser.WithRhinoExpressionClosures, parser.WithRhinoForEach)
	if err != nil {
		return nil, err
	}
	return p, c.Validate(p, condition)
}

func (c *Checker) Validate(p *ast.Program, condition bool) error {
	outer := c.scriptCheck
	outer.retainedStrings = RetainedStringSites(p)
	if condition {
		// Separate request-template expressions may share their globals.
		outer.countedStrings = CountedStringSites(p)
		outer.closedValues = ClosedValueSites(p)
		outer.finiteSources = FiniteFunctionSites(p)
		outer.observedResults = ObservedFunctionResults(p)
	}
	outer.hasStringMethod = AnnotateStringMethods(p)
	outer.strict = outer.strict || strictDirective(p.Body)
	kind, err := outer.statements(p.Body)
	if err != nil {
		return err
	}
	if (c.runtimeSource || len(c.sites) > 0) && *c.caughtValueUse {
		return errors.New("runtime eval supports only the name of a caught error; Rhino error details are engine-specific")
	}
	if !condition && !(portableScalar(kind) || kind == hostText || kind == jsValue || kind == jsObject) {
		return errors.New("expected a scalar request expression")
	}
	return nil
}

type scriptCheck struct {
	closedValues     map[ast.Expression]ClosedValue
	finiteSources    map[*ast.CallExpression]FiniteFunction
	observedResults  map[*ast.CallExpression]ObservedFunction
	hasStringMethod  bool
	haveRoles        bool
	scope            *scriptScope
	inFunction       bool
	ordinaryFunction bool
	strict           bool
	evalTop          bool
	evalDecls        map[*ast.Identifier]bool
	exportSite       *ast.CallExpression
	sites            map[*ast.Program]RuntimeSite
	runtimeSource    bool
	caughtValueUse   *bool
	retainedStrings  map[ast.Expression]bool
	countedStrings   map[ast.Expression]bool
	groupMemberName  string
	groupMemberScope *scriptScope
	groupMemberCalls map[*ast.CallExpression]bool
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
	javaGroupSet
	javaDate
	javaTag
	scalar
	localFunction
	scalarList
	caughtError
	jsValue
	jsObject
	standardBuiltin
)

func (c scriptCheck) expression(expr ast.Expression) (valueKind, error) {
	if v, ok := c.closedValues[expr]; ok {
		if v.OrdinaryObject {
			return jsValue, nil
		}
		return localFunction, nil
	}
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
			if item == nil {
				kind = scalarList
				continue
			}
			itemKind, err := c.expression(item)
			if err != nil {
				return void, err
			}
			if !c.portable(itemKind) && !(itemKind == hostText && c.retainedHostString(node)) {
				return void, errors.New("convert Java host values before storing them in an array")
			}
			if itemKind != text {
				kind = scalarList
			}
		}
		return kind, nil
	case *ast.ObjectLiteral:
		return c.objectLiteral(node)
	case *ast.SpreadElement:
		return c.expression(node.Expression)
	case *ast.OptionalChain:
		return c.expression(node.Expression)
	case *ast.Optional:
		k, err := c.expression(node.Expression)
		if err == nil && !c.portable(k) {
			return void, errors.New("optional chaining requires JavaScript data")
		}
		return k, err
	case *ast.RegExpLiteral:
		return jsValue, nil
	case *ast.ThisExpression:
		if !c.inFunction {
			return void, errors.New("a global JavaScript receiver is unsupported")
		}
		return jsValue, nil
	case *ast.NewExpression:
		if hasSpreadArgument(node.ArgumentList) {
			return void, ErrCallSpread
		}
		k, err := c.expression(node.Callee)
		if err != nil {
			return void, err
		}
		if k != standardBuiltin && k != localFunction && k != jsValue {
			return void, errors.New("expected an ECMAScript constructor")
		}
		return c.localCall(node.ArgumentList)
	case *ast.Identifier:
		if kind, ok := c.scope.lookup(node.Name.String()); ok {
			if kind == caughtError && c.caughtValueUse != nil {
				*c.caughtValueUse = true
			}
			return kind, nil
		}
		if standardGlobal(node.Name.String()) {
			if c.runtimeSource && isErrorConstructor(node.Name.String()) {
				return void, errors.New("engine-specific error metadata in runtime eval is unsupported; use a direct throw or read name/message")
			}
			return standardBuiltin, nil
		}
		switch node.Name.String() {
		case "tag":
			return javaTag, nil
		case "tagAttr":
			return javaMap, nil
		case "undefined":
			return null, nil
		case "J":
			// Ranger's JSON prelude assigns the standard JSON.stringify.
			return standardBuiltin, nil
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
		if IsAbsentGlobal(node.Name.String()) {
			// Goja resolves this reference at the actual point of use. This
			// preserves typeof, short-circuiting, and exception handling.
			return jsValue, nil
		}
		return void, fmt.Errorf("unknown Ranger script binding %q", node.Name.String())
	case *ast.DotExpression:
		if c.retainedHostString(node) {
			return hostText, nil
		}
		return c.property(node.Left, node.Identifier.Name.String())
	case *ast.BracketExpression:
		if c.retainedHostString(node) {
			return hostText, nil
		}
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
		if !c.portable(left) {
			return void, errors.New("expected a literal attribute name on the Ranger binding")
		}
		_, err = c.expression(node.Member)
		return jsValue, err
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
			if _, ok := node.Operand.(*ast.Identifier); ok {
				if _, err := c.localTarget(node.Operand); err != nil {
					return void, err
				}
			}
			return number, c.coercibleOperand(node.Operand)
		case token.MINUS, token.PLUS:
			return number, c.coercibleOperand(node.Operand)
		case token.TYPEOF:
			if key, ctx := ctxLiteralMember(node.Operand); ctx && c.scope.owner("ctx") == nil && observableCtxMethod(key) {
				return text, nil
			}
			if id, ok := node.Operand.(*ast.Identifier); ok && id.Name.String() == "eval" && c.scope.owner("eval") == nil {
				return text, nil
			}
			_, err := c.expression(node.Operand)
			return text, err
		case token.VOID:
			_, err := c.expression(node.Operand)
			return null, err
		case token.DELETE:
			_, err := c.expression(node.Operand)
			return boolean, err
		case token.BITWISE_NOT:
			_, err := c.expression(node.Operand)
			return number, err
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
			if left == hostText && right == hostText && (node.Operator == token.STRICT_EQUAL || node.Operator == token.STRICT_NOT_EQUAL) && !(c.scope.owner("ctx") == nil && RuntimeStringIdentity(node)) && !c.retainedHostString(node) {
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
			if !c.portable(kind) {
				return void, errors.New("unsupported instanceof receiver")
			}
			_, err = c.expression(node.Right)
			return boolean, err
		case token.LESS, token.LESS_OR_EQUAL, token.GREATER, token.GREATER_OR_EQUAL:
			for _, operand := range []ast.Expression{node.Left, node.Right} {
				k, err := c.expression(operand)
				if err != nil {
					return void, err
				}
				if !c.portable(k) && k != hostText {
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
			if c.portable(l) && c.portable(r) {
				return jsValue, nil
			}
			return void, errors.New("expected scalar operands to +")
		case token.MINUS, token.MULTIPLY, token.SLASH, token.REMAINDER:
			if err := c.coercibleOperand(node.Left); err != nil {
				return void, err
			}
			return number, c.coercibleOperand(node.Right)
		default:
			for _, e := range []ast.Expression{node.Left, node.Right} {
				k, err := c.expression(e)
				if err != nil {
					return void, err
				}
				if node.Operator == token.IN && e == node.Right && (k == javaSet || k == javaGroupSet) {
					if name, ok := node.Left.(*ast.StringLiteral); ok && name.Value.String() == "toSource" {
						return boolean, nil
					}
				}
				if !c.portable(k) {
					return void, fmt.Errorf("unsupported Java operand to %s", node.Operator)
				}
			}
			return jsValue, nil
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
			k, err := c.expression(node.Tag)
			if err != nil {
				return void, err
			}
			if k != jsValue && k != localFunction {
				return void, errors.New("expected a JavaScript template tag")
			}
			return c.localCall(node.Expressions)
		}
		_, err := c.expressions(node.Expressions)
		return text, err
	case *ast.FunctionLiteral:
		if node.Async || node.Generator {
			return void, errors.New("expected synchronous function")
		}
		return localFunction, c.function(node.ParameterList, node.Body, node.Name, true, node.DeclarationList)
	case *ast.ArrowFunctionLiteral:
		if node.Async {
			return void, errors.New("expected synchronous function")
		}
		return localFunction, c.function(node.ParameterList, node.Body, nil, false, node.DeclarationList)
	default:
		return void, fmt.Errorf("unsupported expression %T", expr)
	}
}

func (c scriptCheck) property(left ast.Expression, key string) (valueKind, error) {
	if id, ok := left.(*ast.Identifier); ok && key == "name" {
		if kind, _ := c.scope.lookup(id.Name.String()); kind == caughtError {
			return text, nil
		}
	}
	if (key == "name" || key == "message") && c.runtimeSource {
		if args, ok := c.constructedError(left); ok {
			_, err := c.localCall(args)
			return text, err
		}
	}
	if root, ok := left.(*ast.Identifier); ok && root.Name.String() == "ctx" && c.scope.owner("ctx") == nil {
		if key == "result" {
			return boolean, nil
		}
		if getter := ContextBeanGetter(key); getter != "" {
			return c.hostCall(getter, nil)
		}
		if IsAbsentCtxMember(key) {
			return jsValue, nil
		}
	}
	if root, ok := left.(*ast.Identifier); ok && root.Name.String() == "Function" && key == "prototype" && c.scope.owner("Function") == nil {
		return jsObject, nil
	}
	if forbiddenMember(key) {
		return void, fmt.Errorf("unsupported attribute name %q", key)
	}
	parent, err := c.expression(left)
	if err != nil {
		return void, err
	}
	if root, ok := left.(*ast.Identifier); ok && standardGlobal(root.Name.String()) && c.scope.owner(root.Name.String()) == nil {
		if err := checkStandardMember(root.Name.String(), key); err != nil {
			return void, err
		}
	}
	switch parent {
	case javaSet, javaGroupSet:
		if key == "toSource" {
			// NativeJavaObject's Set has no Array.prototype member.
			return jsValue, nil
		}
	case javaTag:
		switch key {
		case "type":
			return hostText, nil
		case "attributes":
			return javaMap, nil
		case "class", "options", "matchType", "validityPeriods",
			"getType", "getAttributes", "getOptions", "getMatchType", "getValidityPeriods",
			"isApplicable", "equals", "hashCode", "toString", "getClass", "notify", "notifyAll", "wait":
			// Other real Java members require a supported wrapper; never
			// let their absence decide a policy.
			return void, fmt.Errorf("unsupported Java tag property %q", key)
		default:
			// Rhino's NativeJavaObject returns undefined for a missing
			// member. Tag attributes belong to tagAttr or tag.attributes.
			return jsValue, nil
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
	if c.portable(parent) {
		return jsValue, nil
	}
	return void, fmt.Errorf("unsupported property %q", key)
}

func (c scriptCheck) expect(expr ast.Expression, want valueKind, also ...valueKind) error {
	got, err := c.expression(expr)
	if err != nil {
		return err
	}
	if slices.Contains(also, got) {
		return nil
	}
	if got != want && got != jsValue && !(got == scalar && portableScalar(want)) && !(want == text && got == hostText) {
		return errors.New("unsupported operand or argument type")
	}
	return nil
}

func (c scriptCheck) coercibleOperand(expr ast.Expression) error {
	k, err := c.expression(expr)
	if err == nil && !c.portable(k) && k != hostText {
		return errors.New("expected a JavaScript operand or Java string")
	}
	return err
}

func (c scriptCheck) call(call *ast.CallExpression) (valueKind, error) {
	args := call.ArgumentList
	if c.countedStrings[call] && c.scope.owner("Object") == nil && c.scope.owner("ctx") == nil {
		return jsObject, c.expect(args[0], hostText)
	}
	if hasSpreadArgument(args) {
		return void, ErrCallSpread
	}
	if c.scope.owner("Function") == nil {
		finite, candidate := c.finiteSources[call]
		if candidate && len(finite.CheckedBodies()) != 0 {
			if _, err := c.expressions(finite.Arguments); err != nil {
				return void, err
			}
		} else {
			candidate = false
		}
		if _, body := ClosedFunction(call); body != nil || c.observedResults[call].Body != nil || candidate {
			for _, arg := range args {
				kind, err := c.expression(arg)
				if err != nil {
					return void, err
				}
				if !portableScalar(kind) && kind != void && kind != jsValue {
					return void, errors.New("a closed Function argument must be a JavaScript scalar")
				}
			}
			return jsValue, nil
		}
	}
	if member, ok := call.Callee.(*ast.DotExpression); ok {
		key := member.Identifier.Name.String()
		if root, ok := member.Left.(*ast.Identifier); ok && root.Name.String() == "ctx" && c.scope.owner("ctx") == nil {
			return c.hostCall(key, args)
		}
		if forbiddenMember(key) {
			return void, fmt.Errorf("unsupported attribute %q", key)
		}
		receiver, err := c.expression(member.Left)
		if err != nil {
			return void, err
		}
		id, simple := member.Left.(*ast.Identifier)
		if receiver == jsValue && simple && c.groupMemberScope != nil && id.Name.String() == c.groupMemberName &&
			c.scope.owner(c.groupMemberName) == c.groupMemberScope && c.scope.owner("ctx") == nil && groupMemberCall(call) {
			// The compiler guards the actual function identity before a group
			// facade may cross this boundary. Other receivers remain guarded.
			if c.groupMemberCalls != nil {
				c.groupMemberCalls[call] = true
			}
			return c.localCall(args[1:])
		}
		switch receiver {
		case text:
			if key == "equals" || key == "equalsIgnoreCase" {
				_, err := c.expressions(args)
				return boolean, err
			}
		case javaMap, javaList, javaTagsList, javaSet, javaGroupSet, javaDate, javaTag:
			return c.javaCall(receiver, key, args)
		case hostText:
			if key == "length" && len(args) == 0 {
				return number, nil
			}
			if len(args) == 1 {
				switch key {
				case "equals":
					// Java String.equals takes Object. Local JS objects and
					// arrays can be compared without calling their methods.
					return boolean, c.expect(args[0], text, boolean, number, null, jsObject, textList, scalarList)
				case "equalsIgnoreCase", "contains", "startsWith", "endsWith":
					return boolean, c.expect(args[0], text)
				}
			}
			return void, fmt.Errorf("unsupported Java String method %q", key)
		}
		if root, ok := member.Left.(*ast.Identifier); ok && standardGlobal(root.Name.String()) {
			if root.Name.String() == "String" && key == "equalsIgnoreCase" {
				_, err := c.expressions(args)
				return boolean, err
			}
			if err := checkStandardMember(root.Name.String(), key); err != nil {
				return void, err
			}
		}
		if !c.portable(receiver) {
			return void, fmt.Errorf("unsupported method %q on Ranger object", key)
		}
		if c.hasStringMethod && key == "equals" && len(args) == 1 && (receiver == jsObject || receiver == jsValue) {
			arg, err := c.expression(args[0])
			if err != nil {
				return void, err
			}
			if arg == hostText {
				return jsValue, nil
			}
			if c.portable(arg) {
				return jsValue, nil
			}
			return void, errors.New("convert Java host values before passing them to a JavaScript function")
		}
		return c.localCall(args)
	}
	if id, ok := call.Callee.(*ast.Identifier); ok && c.scope.owner(id.Name.String()) == nil {
		switch id.Name.String() {
		case "eval":
			return c.directEval(call)
		case "String", "Number", "Boolean", "J":
			if _, err := c.expressions(args); err != nil {
				return void, err
			}
			switch id.Name.String() {
			case "Number":
				return number, nil
			case "Boolean":
				return boolean, nil
			default:
				return text, nil
			}
		}
	}
	binding, err := c.expression(call.Callee)
	if err != nil {
		return void, err
	}
	if binding != localFunction && binding != jsValue && binding != standardBuiltin {
		return void, errors.New("expected a portable function")
	}
	return c.localCall(args)
}

// groupMemberCall is the checked spelling of an explicit group Set receiver.
// Aliases and unrelated Java objects retain their ordinary validation.
func groupMemberCall(call *ast.CallExpression) bool {
	member, ok := call.Callee.(*ast.DotExpression)
	if !ok || (member.Identifier.Name != "call" && member.Identifier.Name != "apply") || len(call.ArgumentList) == 0 {
		return false
	}
	get, ok := call.ArgumentList[0].(*ast.CallExpression)
	if !ok || len(get.ArgumentList) != 0 {
		return false
	}
	method, ok := get.Callee.(*ast.DotExpression)
	if !ok || method.Identifier.Name != "getUserGroups" {
		return false
	}
	ctx, ok := method.Left.(*ast.Identifier)
	return ok && ctx.Name == "ctx"
}

// ErrCallSpread is a Rhino parse error in the source containing the call.
// It can be caught by the caller of runtime eval, outside that source.
var ErrCallSpread = errors.New("spread arguments in calls are not accepted by Ranger Rhino")

func hasSpreadArgument(args []ast.Expression) bool {
	for _, arg := range args {
		if _, spread := arg.(*ast.SpreadElement); spread {
			return true
		}
	}
	return false
}

func (c scriptCheck) directEval(call *ast.CallExpression) (valueKind, error) {
	if len(call.ArgumentList) == 0 {
		return null, nil
	}
	arg := call.ArgumentList[0]
	kind, err := c.expression(arg)
	if err != nil {
		return void, err
	}
	// The source is the first evaluated value. Later arguments still run
	// before the eval body and may change its caller's lexical bindings.
	if _, err := c.expressions(call.ArgumentList[1:]); err != nil {
		return void, err
	}
	lit, ok := arg.(*ast.StringLiteral)
	if !ok {
		switch kind {
		case boolean, number, null, jsObject, textList, scalarList, hostText:
			// ECMAScript eval returns a non-string unchanged. The runtime
			// guard still rejects any unchecked argument that is a JS string.
			return kind, nil
		case text, jsValue, scalar:
			if c.sites == nil {
				return void, errors.New("nested runtime source requires a separately validated site")
			}
			call.CheckedEval = &ast.Program{}
			snapshot := c
			snapshot.scope = cloneScope(c.scope)
			snapshot.sites = nil
			c.sites[call.CheckedEval] = RuntimeSite{snapshot}
			return jsValue, nil
		}
		return void, errors.New("direct eval of JavaScript source requires a string literal")
	}
	// Ranger already expanded the outer source. Parsing the decoded literal
	// a second time must not expand escaped macros or change JSON bindings.
	source := lit.Value.String()
	if strings.ContainsRune(source, '\uFFFD') && lit.Value != unistring.NewFromString(source) {
		return void, errors.New("direct eval literal contains an unpaired UTF-16 surrogate")
	}
	p, err := parser.ParseFile(nil, "<eval>", source, 0, parser.WithDisableSourceMaps)
	if err != nil {
		return void, fmt.Errorf("invalid direct eval literal: %w", err)
	}
	inner := c.child()
	inner.evalTop = true
	inner.strict = inner.strict || strictDirective(p.Body)
	declarations, err := inner.prepareEvalDeclarations(p, c)
	if err != nil {
		return void, err
	}
	kind, err = inner.statements(p.Body)
	if err != nil {
		return void, fmt.Errorf("direct eval literal: %w", err)
	}
	if err := c.recordEvalDeclarations(call, inner, declarations); err != nil {
		return void, err
	}
	if inner.strict && len(declarations) != 0 {
		assignExistingStrictVars(p)
	}
	call.CheckedEval = p
	if kind == void {
		kind = null
	}
	return kind, nil
}

func (c scriptCheck) javaCall(kind valueKind, method string, args []ast.Expression) (valueKind, error) {
	if len(args) == 0 {
		if kind == javaGroupSet && method == "toString" {
			return hostText, nil
		}
		switch kind {
		case javaList, javaTagsList, javaMap, javaSet, javaGroupSet:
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
		case javaList, javaSet, javaGroupSet:
			if method == "contains" {
				return boolean, c.expect(arg, text, null)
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

func scriptLogMethod(name string) bool {
	switch name {
	case "logDebug", "logInfo", "logWarn", "logError", "logFatal":
		return true
	}
	return false
}

// Ranger scalar host methods have a fixed arity except for its family of
// CSV formatting methods, which expose the release's Object... parameters.
func (c scriptCheck) hostCall(method string, args []ast.Expression) (valueKind, error) {
	if IsAbsentCtxMember(method) {
		_, err := c.expressions(args)
		return jsValue, err
	}
	if !c.haveRoles && (method == "isInRole" || method == "isInAnyRole" || method == "getUserRoles" || strings.HasPrefix(method, "urNames")) {
		return void, errors.New("a role snapshot is required for role membership")
	}
	if scriptLogMethod(method) {
		for _, arg := range args {
			kind, err := c.expression(arg)
			if err != nil {
				return void, err
			}
			if len(args) != 1 && !(kind == text || kind == boolean || kind == number || kind == null) {
				return void, fmt.Errorf("unsupported Java method signature for ctx.%s", method)
			}
			if !(c.portable(kind) || kind == hostText || kind == javaGroupSet || kind == javaSet || kind == javaList) {
				return void, fmt.Errorf("unsupported argument type to ctx.%s", method)
			}
		}
		return jsValue, nil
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
	case "getUserRoles", "getResourceZones", "getAllTagTypes":
		result = javaSet
	case "getUserGroups":
		result = javaGroupSet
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
		if k != text && k != hostText && k != null && k != scalar && k != jsValue {
			return void, fmt.Errorf("expected a string or null argument to ctx.%s", method)
		}
	}
	return result, nil
}
