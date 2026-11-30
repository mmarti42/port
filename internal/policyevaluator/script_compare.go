package policyevaluator

import (
	"reflect"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
	"github.com/mmarti42/port/internal/scriptcheck"
)

// This synthetic binding is not a legal JavaScript identifier.
const hostEqualityBinding = "\x00RangerHostEquality"
const hostIdentityBinding = "\x00RangerHostIdentity"
const localReceiverBinding = "\x00RangerLocalReceiver"
const groupMemberBinding = "\x00RangerGroupMethod"
const countedStringPrototypeBinding = "\x00RangerCountedStringPrototype"

// Rhino's Java wrappers compare Java strings by contents for == and by
// reference for ===. Ordinary ECMAScript compares two boxed strings by
// reference in both cases. Adapt only loose comparison AST nodes, preserving
// evaluation order and avoiding edits inside strings, comments and regexps.
func compileRangerAST(program *ast.Program, condition bool) (*goja.Program, error) {
	scriptcheck.AnnotateStringMethods(program)
	groupCalls, err := scriptcheck.AnnotateGroupLoops(program)
	if err != nil {
		return nil, err
	}
	program.GlobalBindings = true
	program.RhinoGroupKeys = true
	program.RhinoBindingDefaults = true
	scriptcheck.AnnotateLocalNumbers(program)
	var countedStrings map[ast.Expression]bool
	if condition {
		countedStrings = scriptcheck.CountedStringSites(program)
	}
	prepareRangerAST(program, groupCalls, countedStrings)
	return goja.CompileAST(program, false)
}

func prepareRangerAST(program *ast.Program, groupCalls map[*ast.CallExpression]bool, countedStrings map[ast.Expression]bool) {
	program.PreserveStatementResult = true
	retainedStrings := scriptcheck.RetainedStringSites(program)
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
			if call, ok := v.Addr().Interface().(*ast.CallExpression); ok && countedStrings[call] {
				callee := call.Callee
				call.Callee = &ast.Identifier{Name: unistring.NewFromString(countedStringPrototypeBinding), Idx: callee.Idx0()}
				call.ArgumentList = append([]ast.Expression{callee}, call.ArgumentList...)
				return
			}
			if call, ok := v.Addr().Interface().(*ast.CallExpression); ok && groupCalls[call] {
				member := call.Callee.(*ast.DotExpression)
				operand := member.Left
				member.Left = &ast.CallExpression{Callee: &ast.Identifier{Name: unistring.NewFromString(groupMemberBinding), Idx: operand.Idx0()}, ArgumentList: []ast.Expression{operand}, LeftParenthesis: operand.Idx0(), RightParenthesis: operand.Idx1()}
				return
			}
			n, ok := v.Addr().Interface().(*ast.BinaryExpression)
			if !ok {
				return
			}
			if n.Operator == token.PLUS {
				n.RhinoConcat = foldedRhinoLiteral(n) == ""
				return
			}
			binding := hostEqualityBinding
			switch n.Operator {
			case token.STRICT_EQUAL, token.STRICT_NOT_EQUAL:
				if !scriptcheck.RuntimeStringIdentity(n) && !retainedStrings[n] {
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
