package policyevaluator

import (
	"reflect"
	"strings"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
	"github.com/mmarti42/port/internal/scriptcheck"
)

// This synthetic binding is not a legal JavaScript identifier.
const hostEqualityBinding = "\x00RangerHostEquality"
const hostIdentityBinding = "\x00RangerHostIdentity"
const localReceiverBinding = "\x00RangerLocalReceiver"

// Rhino's Java wrappers compare Java strings by contents for == and by
// reference for ===. Ordinary ECMAScript compares two boxed strings by
// reference in both cases. Adapt only loose comparison AST nodes, preserving
// evaluation order and avoiding edits inside strings, comments and regexps.
func compileHostComparisons(name, source string) (*goja.Program, error) {
	program, err := parser.ParseFile(nil, name, source, 0, parser.WithDisableSourceMaps)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(source, "==") && !strings.Contains(source, "!=") && !strings.Contains(source, "this") {
		program.GlobalBindings = true
		program.PreserveStatementResult = true
		return goja.CompileAST(program, false)
	}
	return compileRangerAST(program)
}

// This traversal also reaches the checked AST attached to a literal eval.
func compileRangerAST(program *ast.Program) (*goja.Program, error) {
	program.GlobalBindings = true
	prepareRangerAST(program)
	return goja.CompileAST(program, false)
}

func prepareRangerAST(program *ast.Program) {
	program.PreserveStatementResult = true
	seen := map[ast.Node]bool{}
	var visit func(reflect.Value)
	visit = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer, reflect.Interface:
			if v.IsNil() {
				return
			}
			if v.Kind() == reflect.Interface && v.CanSet() {
				if th, ok := v.Interface().(*ast.ThisExpression); ok {
					// An unbound function in a non-strict policy receives the global
					// object. Only a local object is a portable host-independent receiver.
					v.Set(reflect.ValueOf(&ast.CallExpression{Callee: &ast.Identifier{Name: unistring.NewFromString(localReceiverBinding), Idx: th.Idx}, ArgumentList: []ast.Expression{th}, LeftParenthesis: th.Idx, RightParenthesis: th.Idx}))
					return
				}
			}
			if v.Kind() == reflect.Pointer {
				if node, ok := v.Interface().(ast.Node); ok {
					if script, ok := node.(*ast.Program); ok {
						script.PreserveStatementResult = true
					}
					if seen[node] {
						return
					}
					seen[node] = true
				} else {
					return
				}
			}
			visit(v.Elem())
		case reflect.Slice:
			for i := 0; i < v.Len(); i++ {
				visit(v.Index(i))
			}
		case reflect.Struct:
			if v.Type().PkgPath() != "github.com/dop251/goja/ast" {
				return
			}
			for i := 0; i < v.NumField(); i++ {
				if v.Field(i).CanInterface() {
					visit(v.Field(i))
				}
			}
			if !v.CanAddr() {
				return
			}
			n, ok := v.Addr().Interface().(*ast.BinaryExpression)
			if !ok {
				return
			}
			binding := hostEqualityBinding
			switch n.Operator {
			case token.STRICT_EQUAL, token.STRICT_NOT_EQUAL:
				if !scriptcheck.RuntimeStringIdentity(n) {
					return
				}
				binding = hostIdentityBinding
			case token.EQUAL, token.NOT_EQUAL:
			default:
				return
			}
			start, end := n.Left.Idx0(), n.Right.Idx1()
			n.Left = &ast.CallExpression{Callee: &ast.Identifier{Name: unistring.NewFromString(binding), Idx: start}, ArgumentList: []ast.Expression{n.Left, n.Right}, LeftParenthesis: start, RightParenthesis: end}
			n.Right = &ast.BooleanLiteral{Idx: end, Literal: "true", Value: true}
			if n.Operator == token.NOT_EQUAL || n.Operator == token.STRICT_NOT_EQUAL {
				n.Operator = token.STRICT_NOT_EQUAL
			} else {
				n.Operator = token.STRICT_EQUAL
			}
		}
	}
	visit(reflect.ValueOf(program.Body))
}
