package scriptcheck

import (
	"strconv"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
)

// Goja's property keys retain UTF-16 code units, including lone surrogates.
type localStringSlots map[unistring.String]map[unistring.String]bool

func (c scriptCheck) retainedHostString(e ast.Expression) bool {
	return c.retainedStrings[e] && c.scope.owner("ctx") == nil
}

// RetainedStringSites proves that the local containers in a function are used
// exclusively for strict comparisons of their own, statically named slots.
// The ordinary VM evaluates the complete original AST. The proof permits the
// literals and their reads in the checker and selects the host identity binding.
func RetainedStringSites(program *ast.Program) map[ast.Expression]bool {
	var sites map[ast.Expression]bool
	Walk(program, func(n ast.Node) {
		var body *ast.BlockStatement
		switch f := n.(type) {
		case *ast.FunctionLiteral:
			body = f.Body
		case *ast.ArrowFunctionLiteral:
			body, _ = f.Body.(*ast.BlockStatement)
		}
		if body == nil || len(body.List) < 2 {
			return
		}
		ret, ok := body.List[len(body.List)-1].(*ast.ReturnStatement)
		if !ok {
			return
		}
		locals := localStringSlots{}
		var checked []ast.Expression
		for _, stmt := range body.List[:len(body.List)-1] {
			var bindings []*ast.Binding
			switch decl := stmt.(type) {
			case *ast.VariableStatement:
				bindings = decl.List
			case *ast.LexicalDeclaration:
				bindings = decl.List
			case *ast.ExpressionStatement:
				// A directive contains no reads of the local variables.
				if _, literal := decl.Expression.(*ast.StringLiteral); literal {
					continue
				}
				return
			default:
				return
			}
			for _, binding := range bindings {
				id, ok := binding.Target.(*ast.Identifier)
				if !ok || locals[id.Name] != nil {
					return
				}
				slots := retainedLiteral(binding.Initializer)
				if len(slots) == 0 {
					return
				}
				locals[id.Name] = slots
				checked = append(checked, binding.Initializer)
			}
		}
		if len(locals) != 0 && retainedComparison(ret.Argument, locals, &checked) {
			if sites == nil {
				sites = make(map[ast.Expression]bool)
			}
			for _, expr := range checked {
				sites[expr] = true
			}
		}
	})
	return sites
}

func retainedLiteral(expr ast.Expression) map[unistring.String]bool {
	slots := map[unistring.String]bool{}
	switch literal := expr.(type) {
	case *ast.ArrayLiteral:
		for i, v := range literal.Value {
			if v == nil {
				continue
			}
			if _, ok := stableStringRead(v); !ok {
				return nil
			}
			slots[unistring.String(strconv.Itoa(i))] = true
		}
	case *ast.ObjectLiteral:
		for _, prop := range literal.Value {
			field, ok := prop.(*ast.PropertyKeyed)
			if !ok || field.Computed || field.Kind != ast.PropertyKindValue {
				return nil
			}
			key, ok := field.Key.(*ast.StringLiteral)
			if !ok || forbiddenMember(key.Value.String()) {
				return nil
			}
			if _, ok := stableStringRead(field.Value); !ok {
				return nil
			}
			slots[key.Value] = true
		}
	}
	return slots
}

func retainedComparison(expr ast.Expression, locals localStringSlots, checked *[]ast.Expression) bool {
	cmp, ok := expr.(*ast.BinaryExpression)
	if !ok {
		return false
	}
	switch cmp.Operator {
	case token.LOGICAL_AND, token.LOGICAL_OR:
		return retainedComparison(cmp.Left, locals, checked) && retainedComparison(cmp.Right, locals, checked)
	case token.STRICT_EQUAL, token.STRICT_NOT_EQUAL:
	default:
		return false
	}
	read := false
	for _, operand := range []ast.Expression{cmp.Left, cmp.Right} {
		if localSlot(operand, locals) {
			read = true
			*checked = append(*checked, operand)
			continue
		}
		if _, getter := stableStringRead(operand); getter {
			continue
		}
		switch operand.(type) {
		case *ast.NullLiteral, *ast.StringLiteral:
		default:
			return false
		}
	}
	*checked = append(*checked, cmp)
	return read
}

func localSlot(operand ast.Expression, locals localStringSlots) bool {
	var base ast.Expression
	var key unistring.String
	switch member := operand.(type) {
	case *ast.DotExpression:
		base, key = member.Left, member.Identifier.Name
	case *ast.BracketExpression:
		base = member.Left
		switch name := member.Member.(type) {
		case *ast.StringLiteral:
			key = name.Value
		case *ast.NumberLiteral:
			n, err := strconv.Atoi(name.Literal)
			if err != nil || n < 0 || strconv.Itoa(n) != name.Literal {
				return false
			}
			key = unistring.String(name.Literal)
		default:
			return false
		}
	default:
		return false
	}
	id, ok := base.(*ast.Identifier)
	return ok && locals[id.Name][key]
}
