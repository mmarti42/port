package scriptcheck

import (
	"errors"
	"fmt"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
)

// The checker follows lexical scopes and visits code even when the current
// request could never execute it. The JavaScript VM evaluates the program.
type scriptScope struct {
	parent   *scriptScope
	vars     map[string]valueKind
	varNames map[string]bool
	function bool
}

func newScriptScope(parent *scriptScope) *scriptScope {
	return &scriptScope{parent: parent, vars: map[string]valueKind{}, function: parent == nil}
}

func (s *scriptScope) owner(name string) *scriptScope {
	for ; s != nil; s = s.parent {
		if _, ok := s.vars[name]; ok {
			return s
		}
	}
	return nil
}

func (s *scriptScope) lookup(name string) (valueKind, bool) {
	if owner := s.owner(name); owner != nil {
		return owner.vars[name], true
	}
	return void, false
}

func (s *scriptScope) storedKind(kind valueKind) valueKind {
	if s.parent == nil && kind == hostText {
		// Rhino reads a Java String from script-level JSR-223 Bindings as
		// a primitive JS string. A function-local variable keeps its wrapper.
		return text
	}
	return kind
}

func (c scriptCheck) child() scriptCheck {
	c.scope = newScriptScope(c.scope)
	return c
}

func portableScalar(k valueKind) bool {
	return k == scalar || k == number || k == boolean || k == text || k == null
}

func joined(left, right valueKind) (valueKind, error) {
	if left == right {
		return left, nil
	}
	if portableScalar(left) && portableScalar(right) {
		return scalar, nil
	}
	ordinary := scriptCheck{}
	if ordinary.portable(left) && ordinary.portable(right) {
		return jsValue, nil
	}
	if left == null {
		return right, nil
	}
	if right == null {
		return left, nil
	}
	if left == void {
		return right, nil
	}
	if right == void {
		return left, nil
	}
	return void, errors.New("cannot combine incompatible Ranger script values")
}

func (c scriptCheck) alternatives(left, right ast.Expression) (valueKind, error) {
	l, err := c.expression(left)
	if err != nil {
		return void, err
	}
	r, err := c.expression(right)
	if err != nil {
		return void, err
	}
	return joined(l, r)
}

func (c scriptCheck) expressions(exprs []ast.Expression) (valueKind, error) {
	kind := void
	for _, expr := range exprs {
		var err error
		kind, err = c.expression(expr)
		if err != nil {
			return void, err
		}
	}
	return kind, nil
}

func (c scriptCheck) localTarget(expr ast.Expression) (string, error) {
	name, ok := expr.(*ast.Identifier)
	if !ok || c.scope.owner(name.Name.String()) == nil {
		return "", errors.New("assignment requires a declared local variable")
	}
	return name.Name.String(), nil
}

func (c scriptCheck) assignment(a *ast.AssignExpression) (valueKind, error) {
	if id, ok := a.Left.(*ast.Identifier); ok && id.Name == "StopIteration" && c.scope.owner("StopIteration") == nil && a.Operator == token.ASSIGN {
		return c.expression(a.Right)
	}
	if prop, ok := a.Left.(*ast.DotExpression); ok && prop.Identifier.Name.String() == "result" && a.Operator == token.ASSIGN {
		if root, ok := prop.Left.(*ast.Identifier); ok && root.Name.String() == "ctx" && c.scope.owner("ctx") == nil {
			return boolean, c.expect(a.Right, boolean)
		}
	}
	switch target := a.Left.(type) {
	case ast.Pattern:
		if !ast.HasBindingDefault(target) {
			return void, errors.New("assignment requires a declared local variable")
		}
		if a.Operator != token.ASSIGN {
			return void, errors.New("expected a simple assignment for a binding pattern")
		}
		kind, err := c.expression(a.Right)
		if err != nil || !c.portable(kind) {
			if err == nil {
				err = errors.New("destructuring requires JavaScript data")
			}
			return void, err
		}
		return kind, c.visitPattern(target, func(id *ast.Identifier) error {
			name, err := c.localTarget(id)
			if err == nil {
				c.scope.owner(name).vars[name] = jsValue
			}
			return err
		})
	case *ast.DotExpression:
		if forbiddenMember(target.Identifier.Name.String()) {
			return void, errors.New("unsupported assignment target")
		}
		return c.memberAssignment(target.Left, nil, a.Right)
	case *ast.BracketExpression:
		return c.memberAssignment(target.Left, target.Member, a.Right)
	}
	name, err := c.localTarget(a.Left)
	if err != nil {
		return void, err
	}
	right, err := c.expression(a.Right)
	if err != nil {
		return void, err
	}
	owner := c.scope.owner(name)
	left := owner.vars[name]
	switch a.Operator {
	case token.ASSIGN:
		// Both branches can assign to the same outer variable. Retain a
		// conservative type for references following the conditional.
		kind, err := joined(left, owner.storedKind(right))
		if err != nil {
			return void, err
		}
		owner.vars[name] = kind
	case token.ADD_ASSIGN, token.SUBTRACT_ASSIGN, token.MULTIPLY_ASSIGN, token.QUOTIENT_ASSIGN, token.REMAINDER_ASSIGN,
		token.PLUS, token.MINUS, token.MULTIPLY, token.SLASH, token.REMAINDER:
	default:
		if !(c.portable(left) && c.portable(right)) {
			return void, fmt.Errorf("unsupported Java operand to assignment %s", a.Operator)
		}
	}
	return right, nil
}

func (c scriptCheck) writableMember(base, key ast.Expression) error {
	receiver, err := c.expression(base)
	if err != nil {
		return err
	}
	switch receiver {
	case jsObject, jsValue, scalarList, textList, attributeMap, groupMap, multiValueMap, groupAggregate:
	default:
		return errors.New("expected a writable JavaScript object")
	}
	if key != nil {
		if lit, ok := key.(*ast.StringLiteral); ok && forbiddenMember(lit.Value.String()) {
			return errors.New("unsupported assignment target")
		}
		if _, err := c.expression(key); err != nil {
			return err
		}
	}
	return nil
}

func (c scriptCheck) memberAssignment(base, key, value ast.Expression) (valueKind, error) {
	if err := c.writableMember(base, key); err != nil {
		return void, err
	}
	k, err := c.expression(value)
	if err != nil {
		return void, err
	}
	if !c.portable(k) {
		return void, errors.New("convert Java host values before storing them in a JavaScript object")
	}
	return k, nil
}

func (c scriptCheck) declare(target ast.BindingTarget, kind valueKind, varScoped bool) error {
	id, ok := target.(*ast.Identifier)
	if c.evalTop && varScoped && (!ok || !c.evalDecls[id]) {
		return errors.New("var declarations in direct eval require a top-level declaration in a non-strict caller function")
	}
	if !ok {
		if !c.portable(kind) {
			return errors.New("destructuring requires JavaScript data")
		}
		return c.declarePattern(target, varScoped)
	}
	name := id.Name.String()
	switch name {
	case "ctx":
		// The script-level JSR-223 binding also receives the Ranger result.
		// Ordinary function and block bindings belong exclusively to JS.
		if c.scope.parent == nil || varScoped && !c.inFunction {
			return fmt.Errorf("local variable shadows Ranger or standard binding %q", name)
		}
	case "_ctx", "REQ", "RES", "USER", "UG", "UGA", "UGNAMES", "URNAMES", "TAGS", "TAGNAMES", "TAG", "tag", "tagAttr", "Object", "Array", "String", "Boolean", "Number", "Math", "J", "undefined":
		return fmt.Errorf("local variable shadows Ranger or standard binding %q", name)
	}
	scope := c.scope
	for varScoped && !scope.function {
		scope = scope.parent
	}
	if varScoped {
		scope.markVar(name)
	}
	scope.vars[name] = scope.storedKind(kind)
	return nil
}

func (c scriptCheck) bindings(bindings []*ast.Binding, varScoped bool) error {
	for _, binding := range bindings {
		k := null
		if binding.Initializer != nil {
			var err error
			k, err = c.expression(binding.Initializer)
			if err != nil {
				return err
			}
		} else if id, ok := binding.Target.(*ast.Identifier); ok && c.evalDecls[id] {
			// A var declaration without an initializer preserves its current value.
			k = c.scope.vars[id.Name.String()]
		}
		if err := c.declare(binding.Target, k, varScoped); err != nil {
			return err
		}
	}
	return nil
}

func (c scriptCheck) function(params *ast.ParameterList, body ast.ConciseBody, name *ast.Identifier, ordinary bool, vars []*ast.VariableDeclaration) error {
	child := c.child()
	child.scope.function = true
	child.inFunction = true
	child.ordinaryFunction = ordinary
	child.evalTop = false
	child.evalDecls, child.exportSite = nil, nil
	if block, ok := body.(*ast.BlockStatement); ok {
		child.strict = child.strict || strictDirective(block.List)
	}
	child.scope.vars["arguments"] = scalarList
	// var shadows the host throughout the entire function, including reads
	// before an initializer nested inside a conditional or a loop.
	for _, decl := range vars {
		for _, b := range decl.List {
			if id, ok := b.Target.(*ast.Identifier); ok && id.Name == "ctx" {
				child.scope.vars["ctx"] = jsValue
			}
		}
	}
	if name != nil {
		if err := child.declare(name, localFunction, false); err != nil {
			return err
		}
	}
	if params.Rest != nil {
		id, ok := params.Rest.(*ast.Identifier)
		if !ok {
			return errors.New("expected a local rest parameter")
		}
		if err := child.declare(id, scalarList, false); err != nil {
			return err
		}
	}
	for _, p := range params.List {
		if p.Initializer != nil {
			if _, err := child.expression(p.Initializer); err != nil {
				return err
			}
		}
		if err := child.declare(p.Target, jsValue, false); err != nil {
			return err
		}
		if id, ok := p.Target.(*ast.Identifier); ok {
			child.scope.markVar(id.Name.String())
		}
	}
	switch b := body.(type) {
	case *ast.BlockStatement:
		_, err := child.statements(b.List)
		return err
	case *ast.ExpressionBody:
		return child.returnValue(b.Expression)
	}
	return errors.New("unsupported function body")
}

func (c scriptCheck) declarePattern(target ast.Expression, varScoped bool) error {
	return c.visitPattern(target, func(id *ast.Identifier) error { return c.declare(id, jsValue, varScoped) })
}

func (c scriptCheck) visitPattern(target ast.Expression, bind func(*ast.Identifier) error) error {
	return c.visitBindingTarget(target, bind, ast.HasBindingDefault(target))
}

func (c scriptCheck) visitBindingTarget(target ast.Expression, bind func(*ast.Identifier) error, hasDefault bool) error {
	switch n := target.(type) {
	case nil:
		return nil
	case *ast.Identifier:
		return bind(n)
	case *ast.AssignExpression:
		if _, err := c.expression(n.Right); err != nil {
			return err
		}
		return c.visitBindingTarget(n.Left, bind, hasDefault)
	case *ast.ArrayPattern:
		if n.Rest != nil {
			return errors.New("the Ranger Rhino parser does not support rest elements in array binding patterns")
		}
		for _, p := range n.Elements {
			if err := c.visitBindingTarget(p, bind, hasDefault); err != nil {
				return err
			}
		}
		return nil
	case *ast.ObjectPattern:
		if n.Rest != nil {
			return errors.New("the Ranger Rhino parser does not support rest properties in object binding patterns")
		}
		for _, p := range n.Properties {
			switch prop := p.(type) {
			case *ast.PropertyShort:
				if prop.Initializer != nil {
					if _, err := c.expression(prop.Initializer); err != nil {
						return err
					}
				}
				if err := bind(&prop.Name); err != nil {
					return err
				}
			case *ast.PropertyKeyed:
				if prop.Computed {
					if hasDefault {
						return errors.New("Rhino rejects computed object keys in binding patterns with defaults")
					}
					if _, err := c.expression(prop.Key); err != nil {
						return err
					}
				}
				if key, ok := prop.Key.(*ast.StringLiteral); ok && forbiddenMember(key.Value.String()) {
					return fmt.Errorf("unsupported destructuring key %q", key.Value)
				}
				if err := c.visitBindingTarget(prop.Value, bind, hasDefault); err != nil {
					return err
				}
			default:
				return fmt.Errorf("unsupported destructuring member %T", p)
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported variable binding %T", target)
	}
}

func (c scriptCheck) returnValue(expr ast.Expression) error {
	if expr == nil {
		return nil
	}
	k, err := c.expression(expr)
	if err != nil {
		return err
	}
	if !c.portable(k) {
		return errors.New("convert Java host values before returning them from a JavaScript function")
	}
	return nil
}

func (c scriptCheck) localCall(args []ast.Expression) (valueKind, error) {
	for _, a := range args {
		k, err := c.expression(a)
		if err != nil {
			return void, err
		}
		if !c.portable(k) {
			return void, errors.New("convert Java host values before passing them to a JavaScript function")
		}
	}
	return jsValue, nil
}

func (c scriptCheck) statements(body []ast.Statement) (valueKind, error) {
	// Named functions are visible to calls preceding their declarations.
	for _, s := range body {
		switch decl := s.(type) {
		case *ast.FunctionDeclaration:
			if c.evalTop && !c.evalDecls[decl.Function.Name] {
				return void, errors.New("function declarations in direct eval require Rhino declaration semantics")
			}
			if err := c.declare(decl.Function.Name, localFunction, false); err != nil {
				return void, err
			}
		case *ast.VariableStatement:
			for _, b := range decl.List {
				if id, ok := b.Target.(*ast.Identifier); ok && c.scope.owner(id.Name.String()) == nil {
					if err := c.declare(id, jsValue, true); err != nil {
						return void, err
					}
				}
			}
		case *ast.LexicalDeclaration:
			if c.evalTop {
				return void, errors.New("lexical declarations in direct eval have different scope in Ranger Rhino")
			}
			for _, b := range decl.List {
				if id, ok := b.Target.(*ast.Identifier); ok {
					if err := c.declare(id, jsValue, false); err != nil {
						return void, err
					}
				}
			}
		}
	}
	result := void
	for _, s := range body {
		step := c
		step.exportSite = nil
		if expr, ok := s.(*ast.ExpressionStatement); ok && c.scope.function {
			step.exportSite, _ = expr.Expression.(*ast.CallExpression)
		}
		k, err := step.statement(s)
		if err != nil {
			return void, err
		}
		if k != void {
			result = k
		}
	}
	return result, nil
}

func (c scriptCheck) loop(test ast.Expression, body ast.Statement) (valueKind, error) {
	if test != nil {
		if _, err := c.expression(test); err != nil {
			return void, err
		}
	}
	return c.statement(body)
}

func (c scriptCheck) rangeLoop(into ast.ForInto, source ast.Expression, body ast.Statement, keys, each bool, rhinoSharedScope *bool) (valueKind, error) {
	if each {
		var init ast.Expression
		switch decl := into.(type) {
		case *ast.ForIntoVar:
			init = decl.Binding.Initializer
		case *ast.ForDeclaration:
			init = decl.Initializer
		}
		if init != nil {
			if _, err := c.expression(init); err != nil {
				return void, err
			}
		}
	}
	kind, err := c.rangeSource(source, each)
	if err != nil {
		return void, err
	}
	*rhinoSharedScope = kind == javaGroupSet
	if kind == javaGroupSet {
		if decl, ok := into.(*ast.ForDeclaration); ok && decl.IsConst {
			return void, ErrGroupConstLoop
		}
	}
	value := text
	if each {
		value = jsValue
	} else if keys {
		switch kind {
		case textList, scalarList, attributeMap, groupMap, multiValueMap, jsObject, jsValue, javaGroupSet:
		default:
			return void, errors.New("expected an enumerable object")
		}
	} else {
		switch kind {
		case textList, text:
		case scalarList, jsValue:
			value = jsValue
		case javaGroupSet:
			value = hostText
		default:
			return void, errors.New("expected an iterable scalar collection")
		}
	}
	child := c.child()
	var iterator *ast.Identifier
	switch i := into.(type) {
	case *ast.ForIntoVar:
		iterator, _ = i.Binding.Target.(*ast.Identifier)
		err = child.declare(i.Binding.Target, value, true)
	case *ast.ForDeclaration:
		iterator, _ = i.Target.(*ast.Identifier)
		err = child.declare(i.Target, value, false)
	case *ast.ForIntoExpression:
		iterator, _ = i.Expression.(*ast.Identifier)
		if each {
			switch target := i.Expression.(type) {
			case *ast.ArrayPattern, *ast.ObjectPattern:
				err = child.visitPattern(target, func(id *ast.Identifier) error {
					name, err := child.localTarget(id)
					if err == nil {
						child.scope.owner(name).vars[name] = jsValue
					}
					return err
				})
				if err != nil {
					return void, err
				}
				return child.statement(body)
			case *ast.DotExpression:
				if forbiddenMember(target.Identifier.Name.String()) {
					return void, errors.New("unsupported assignment target")
				}
				return child.eachMemberBody(target.Left, nil, body)
			case *ast.BracketExpression:
				return child.eachMemberBody(target.Left, target.Member, body)
			}
		}
		var name string
		name, err = child.localTarget(i.Expression)
		if err == nil {
			owner := child.scope.owner(name)
			owner.vars[name], err = joined(owner.vars[name], value)
		}
	default:
		err = errors.New("unsupported loop binding")
	}
	if err != nil {
		return void, err
	}
	if each && kind == javaGroupSet && iterator != nil {
		child.groupMemberName = iterator.Name.String()
		child.groupMemberScope = child.scope.owner(child.groupMemberName)
	}
	return child.statement(body)
}

// EnumeratedCtxMethod names the verified NativeJavaMethod wrappers with
// no enumerable properties. This capability is only used as a loop source.
func EnumeratedCtxMethod(name string) bool {
	return name == "getUser" || name == "getUserGroups" || name == "getUserRoles"
}

func (c scriptCheck) rangeSource(source ast.Expression, each bool) (valueKind, error) {
	if dot, ok := source.(*ast.DotExpression); each && ok && EnumeratedCtxMethod(dot.Identifier.Name.String()) {
		if id, ok := dot.Left.(*ast.Identifier); ok && id.Name == "ctx" && c.scope.owner("ctx") == nil {
			return jsValue, nil
		}
	}
	return c.expression(source)
}

func (c scriptCheck) eachMemberBody(base, key ast.Expression, body ast.Statement) (valueKind, error) {
	if err := c.writableMember(base, key); err != nil {
		return void, err
	}
	return c.statement(body)
}

func (c scriptCheck) statement(s ast.Statement) (valueKind, error) {
	switch n := s.(type) {
	case nil, *ast.EmptyStatement, *ast.BranchStatement:
		return void, nil
	case *ast.ExpressionStatement:
		return c.expression(n.Expression)
	case *ast.BlockStatement:
		return c.child().statements(n.List)
	case *ast.VariableStatement:
		return void, c.bindings(n.List, true)
	case *ast.LexicalDeclaration:
		return void, c.bindings(n.List, false)
	case *ast.FunctionDeclaration:
		_, err := c.expression(n.Function)
		return void, err
	case *ast.ReturnStatement:
		return void, c.returnValue(n.Argument)
	case *ast.IfStatement:
		if _, err := c.expression(n.Test); err != nil {
			return void, err
		}
		a, err := c.statement(n.Consequent)
		if err != nil {
			return void, err
		}
		b, err := c.statement(n.Alternate)
		if err != nil {
			return void, err
		}
		return joined(a, b)
	case *ast.ForStatement:
		child := c.child()
		var err error
		switch i := n.Initializer.(type) {
		case nil:
		case *ast.ForLoopInitializerVarDeclList:
			err = child.bindings(i.List, true)
		case *ast.ForLoopInitializerLexicalDecl:
			err = child.bindings(i.LexicalDeclaration.List, false)
		case *ast.ForLoopInitializerExpression:
			_, err = child.expression(i.Expression)
		default:
			err = errors.New("unsupported for initializer")
		}
		if err != nil {
			return void, err
		}
		if n.Update != nil {
			if _, err = child.expression(n.Update); err != nil {
				return void, err
			}
		}
		return child.loop(n.Test, n.Body)
	case *ast.ForInStatement:
		return c.rangeLoop(n.Into, n.Source, n.Body, true, n.Each, &n.RhinoSharedScope)
	case *ast.LabelledStatement:
		if loop, ok := n.Statement.(*ast.ForInStatement); ok && loop.Each {
			return c.statement(loop)
		}
		return void, fmt.Errorf("unsupported statement %T", s)
	case *ast.ForOfStatement:
		return c.rangeLoop(n.Into, n.Source, n.Body, false, false, &n.RhinoSharedScope)
	case *ast.WhileStatement:
		return c.loop(n.Test, n.Body)
	case *ast.DoWhileStatement:
		return c.loop(n.Test, n.Body)
	case *ast.ThrowStatement:
		if args, ok := c.constructedError(n.Argument); c.runtimeSource && ok {
			_, err := c.localCall(args)
			return void, err
		}
		_, err := c.expression(n.Argument)
		return void, err
	case *ast.TryStatement:
		result, err := c.statement(n.Body)
		if err != nil {
			return void, err
		}
		if n.Catch != nil {
			child := c.child()
			if p := n.Catch.Parameter; p != nil {
				if err := child.declare(p, caughtError, false); err != nil {
					return void, err
				}
			}
			other, err := child.statements(n.Catch.Body.List)
			if err != nil {
				return void, err
			}
			result, err = joined(result, other)
			if err != nil {
				return void, err
			}
		}
		if n.Finally != nil {
			if _, err := c.statement(n.Finally); err != nil {
				return void, err
			}
		}
		return result, nil
	case *ast.SwitchStatement:
		if _, err := c.expression(n.Discriminant); err != nil {
			return void, err
		}
		child := c.child()
		k := void
		for _, clause := range n.Body {
			if clause.Test != nil {
				if _, err := child.expression(clause.Test); err != nil {
					return void, err
				}
			}
			v, err := child.statements(clause.Consequent)
			if err != nil {
				return void, err
			}
			k, err = joined(k, v)
			if err != nil {
				return void, err
			}
		}
		return k, nil
	default:
		return void, fmt.Errorf("unsupported statement %T", s)
	}
}
