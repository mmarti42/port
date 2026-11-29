package scriptcheck

import (
	"regexp"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
)

var simpleParameter = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)

// ClosedFunction recognizes an immediate call of a literal Function constructor.
// It returns the constructor binding slot and an independently parsed, closed
// function expression. The caller retains the outer JavaScript call semantics.
func ClosedFunction(call *ast.CallExpression) (*ast.Expression, *ast.Program) {
	return closedConstructor(call.Callee)
}

func closedConstructor(expr ast.Expression) (*ast.Expression, *ast.Program) {
	return closedConstructorWithReturn(expr, closedExpression)
}

func closedConstructorWithReturn(expr ast.Expression, validReturn func(ast.Expression, map[string]bool) bool) (*ast.Expression, *ast.Program) {
	var callee *ast.Expression
	var args []ast.Expression
	switch ctor := expr.(type) {
	case *ast.CallExpression:
		callee, args = &ctor.Callee, ctor.ArgumentList
	case *ast.NewExpression:
		callee, args = &ctor.Callee, ctor.ArgumentList
	default:
		return nil, nil
	}
	id, ok := (*callee).(*ast.Identifier)
	if !ok || id.Name != "Function" {
		return nil, nil
	}
	tree := LiteralFunctionBody(args)
	if tree == nil {
		return nil, nil
	}
	fn := tree.Body[0].(*ast.ExpressionStatement).Expression.(*ast.FunctionLiteral)
	params := make(map[string]bool)
	for _, param := range fn.ParameterList.List {
		params[param.Target.(*ast.Identifier).Name.String()] = true
	}
	for _, stmt := range fn.Body.List {
		switch s := stmt.(type) {
		case *ast.EmptyStatement:
		case *ast.ExpressionStatement:
			if !closedExpression(s.Expression, params) {
				return nil, nil
			}
		case *ast.ReturnStatement:
			if s.Argument != nil && !validReturn(s.Argument, params) {
				return nil, nil
			}
		default:
			return nil, nil
		}
	}
	return callee, tree
}

// LiteralFunctionBody parses the independently delimited source for scope
// analysis. Parsing alone never admits the body for execution.
func LiteralFunctionBody(args []ast.Expression) *ast.Program {
	params := make(map[string]bool)
	var names []string
	var body string
	for i, arg := range args {
		literal, ok := arg.(*ast.StringLiteral)
		if !ok {
			return nil
		}
		s := literal.Value.String()
		if unistring.NewFromString(s) != literal.Value {
			return nil
		}
		if i == len(args)-1 {
			body = s
			break
		}
		if !simpleParameter.MatchString(s) || params[s] || s == "arguments" || s == "eval" || s == "Function" || s == "undefined" {
			return nil
		}
		params[s] = true
		names = append(names, s)
	}
	head := "(function(" + strings.Join(names, ",") + "){"
	source := head + "\n" + body + "\n})"
	tree, err := parser.ParseFile(nil, "literal Function", source, 0, parser.WithDisableSourceMaps)
	if err != nil || len(tree.Body) != 1 {
		return nil
	}
	stmt, ok := tree.Body[0].(*ast.ExpressionStatement)
	if !ok {
		return nil
	}
	fn, ok := stmt.Expression.(*ast.FunctionLiteral)
	if !ok || int(fn.Body.LeftBrace) != len(head) || int(fn.Body.RightBrace) != len(source)-1 {
		return nil
	}
	return tree
}

// This is a capability check on Goja's AST. Goja executes the accepted code.
// The only permitted observation of this is its type or identity vs undefined.
func closedExpression(expr ast.Expression, params map[string]bool) bool {
	switch e := expr.(type) {
	case *ast.BooleanLiteral, *ast.StringLiteral, *ast.NullLiteral:
		return true
	case *ast.NumberLiteral:
		return !strings.HasSuffix(e.Literal, "n")
	case *ast.Identifier:
		return params[e.Name.String()] || e.Name == "undefined"
	case *ast.UnaryExpression:
		switch e.Operator {
		case token.TYPEOF:
			switch operand := e.Operand.(type) {
			case *ast.ThisExpression:
				return true
			case *ast.Identifier:
				// The independent realm retains its own ECMAScript globals.
				// Ranger's ctx and policy bindings are absent from it.
				name := operand.Name.String()
				switch name {
				case "Math", "JSON", "Array", "undefined", "ctx":
					return true
				}
				return params[name] || IsAbsentGlobal(name)
			}
		case token.NOT, token.MINUS, token.PLUS, token.VOID:
			return closedExpression(e.Operand, params)
		}
	case *ast.BinaryExpression:
		switch e.Operator {
		case token.STRICT_EQUAL, token.STRICT_NOT_EQUAL:
			if thisAndUndefined(e.Left, e.Right) || thisAndUndefined(e.Right, e.Left) {
				return true
			}
		case token.PLUS, token.MINUS, token.MULTIPLY, token.SLASH, token.REMAINDER,
			token.LESS, token.LESS_OR_EQUAL, token.GREATER, token.GREATER_OR_EQUAL,
			token.LOGICAL_AND, token.LOGICAL_OR:
		default:
			return false
		}
		return closedExpression(e.Left, params) && closedExpression(e.Right, params)
	}
	return false
}

func thisAndUndefined(left, right ast.Expression) bool {
	_, receiver := left.(*ast.ThisExpression)
	name, id := right.(*ast.Identifier)
	return receiver && id && name.Name == "undefined"
}
