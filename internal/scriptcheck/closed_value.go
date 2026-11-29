package scriptcheck

import (
	"regexp"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
)

// ClosedValue describes a verified constructor used as a first-class function.
type ClosedValue struct {
	Slot           *ast.Expression
	Body           *ast.Program
	SyntaxError    bool
	OrdinaryObject bool
}

// A stored function can be observed through calls, strict identity and length.
// Certify its complete use before allowing it to escape the immediate call.
// This profile admits no mutation, object reflection, external calls or export.
func ClosedValueSites(p *ast.Program) map[ast.Expression]ClosedValue {
	if !strings.Contains(p.File.Source(), "Function") && !strings.Contains(p.File.Source(), "\\u") {
		return nil
	}
	if sites := pureFunctionObjects(p); len(sites) != 0 {
		return sites
	}
	s := closedValueScope{names: map[string]closedUse{}, sites: map[ast.Expression]ClosedValue{}}
	for _, stmt := range p.Body {
		switch n := stmt.(type) {
		case *ast.EmptyStatement:
		case *ast.ExpressionStatement:
			if s.use(n.Expression) != closedScalarUse {
				return nil
			}
		case *ast.VariableStatement:
			if !s.declarations(n.List) {
				return nil
			}
		case *ast.LexicalDeclaration:
			if !s.declarations(n.List) {
				return nil
			}
		case *ast.FunctionDeclaration:
			fn := n.Function
			if fn.Name == nil || fn.Async || fn.Generator || len(fn.ParameterList.List) != 0 || fn.ParameterList.Rest != nil || len(fn.Body.List) != 1 {
				return nil
			}
			ret, ok := fn.Body.List[0].(*ast.ReturnStatement)
			if !ok || s.use(ret.Argument) != closedCallableUse || !s.define(fn.Name, closedFactoryUse) {
				return nil
			}
		case *ast.TryStatement:
			if !s.caughtSyntax(n) {
				return nil
			}
		default:
			return nil
		}
	}
	return s.sites
}

var invalidReturnOperand = regexp.MustCompile(`^[ \t]*return[ \t]*[)\]][ \t]*;?[ \t]*$`)

// Both engines reject a closing delimiter in return's operand position. Only
// the standard error name may be observed; their diagnostic text differs.
func (s *closedValueScope) caughtSyntax(n *ast.TryStatement) bool {
	if n.Catch == nil || n.Finally != nil || len(n.Catch.Body.List) != 1 || len(n.Body.List) == 0 {
		return false
	}
	id, ok := n.Catch.Parameter.(*ast.Identifier)
	if !ok {
		return false
	}
	catch, ok := n.Catch.Body.List[0].(*ast.ExpressionStatement)
	if !ok {
		return false
	}
	cmp, ok := catch.Expression.(*ast.BinaryExpression)
	if !ok || cmp.Operator != token.STRICT_EQUAL && cmp.Operator != token.STRICT_NOT_EQUAL {
		return false
	}
	if !errorNameComparison(cmp.Left, cmp.Right, id) && !errorNameComparison(cmp.Right, cmp.Left, id) {
		return false
	}
	first, ok := n.Body.List[0].(*ast.ExpressionStatement)
	if !ok {
		return false
	}
	var slot *ast.Expression
	var args []ast.Expression
	switch ctor := first.Expression.(type) {
	case *ast.CallExpression:
		slot, args = &ctor.Callee, ctor.ArgumentList
	case *ast.NewExpression:
		slot, args = &ctor.Callee, ctor.ArgumentList
	default:
		return false
	}
	name, ok := (*slot).(*ast.Identifier)
	if !ok || name.Name != "Function" || len(args) != 1 {
		return false
	}
	body, ok := args[0].(*ast.StringLiteral)
	if !ok || !invalidReturnOperand.MatchString(body.Value.String()) {
		return false
	}
	_, err := parser.ParseFile(nil, "literal Function", "(function(){\n"+body.Value.String()+"\n})", 0, parser.WithDisableSourceMaps)
	if err == nil {
		return false
	}
	for _, stmt := range n.Body.List[1:] {
		e, ok := stmt.(*ast.ExpressionStatement)
		if !ok || s.use(e.Expression) != closedScalarUse {
			return false
		}
	}
	s.sites[first.Expression] = ClosedValue{Slot: slot, SyntaxError: true}
	return true
}

func errorNameComparison(left, right ast.Expression, caught *ast.Identifier) bool {
	member, ok := left.(*ast.DotExpression)
	if !ok || member.Identifier.Name != "name" {
		return false
	}
	object, ok := member.Left.(*ast.Identifier)
	_, literal := right.(*ast.StringLiteral)
	return ok && object.Name == caught.Name && literal
}

type closedUse uint8

const (
	closedInvalidUse closedUse = iota
	closedScalarUse
	closedCallableUse
	closedFactoryUse
)

type closedValueScope struct {
	names map[string]closedUse
	sites map[ast.Expression]ClosedValue
}

func (s *closedValueScope) define(id *ast.Identifier, k closedUse) bool {
	name := id.Name.String()
	if !IsAbsentGlobal(name) || s.names[name] != closedInvalidUse || k == closedInvalidUse {
		return false
	}
	s.names[name] = k
	return true
}

func (s *closedValueScope) declarations(list []*ast.Binding) bool {
	for _, b := range list {
		id, ok := b.Target.(*ast.Identifier)
		if !ok || !s.define(id, s.use(b.Initializer)) {
			return false
		}
	}
	return true
}

func (s *closedValueScope) use(expr ast.Expression) closedUse {
	if slot, body := closedConstructor(expr); body != nil {
		s.sites[expr] = ClosedValue{Slot: slot, Body: body}
		return closedCallableUse
	}
	switch n := expr.(type) {
	case *ast.BooleanLiteral, *ast.StringLiteral, *ast.NullLiteral:
		return closedScalarUse
	case *ast.NumberLiteral:
		if !strings.HasSuffix(n.Literal, "n") {
			return closedScalarUse
		}
	case *ast.Identifier:
		if n.Name == "undefined" {
			return closedScalarUse
		}
		return s.names[n.Name.String()]
	case *ast.DotExpression:
		if n.Identifier.Name == "length" && s.use(n.Left) == closedCallableUse {
			return closedScalarUse
		}
	case *ast.CallExpression:
		switch s.use(n.Callee) {
		case closedCallableUse:
			for _, a := range n.ArgumentList {
				if s.use(a) != closedScalarUse {
					return closedInvalidUse
				}
			}
			return closedScalarUse
		case closedFactoryUse:
			if len(n.ArgumentList) == 0 {
				return closedCallableUse
			}
		}
	case *ast.BinaryExpression:
		left, right := s.use(n.Left), s.use(n.Right)
		if left == closedInvalidUse || right == closedInvalidUse {
			return closedInvalidUse
		}
		switch n.Operator {
		case token.STRICT_EQUAL, token.STRICT_NOT_EQUAL:
			return closedScalarUse
		case token.LOGICAL_AND, token.LOGICAL_OR:
			if left == closedScalarUse && right == closedScalarUse {
				return closedScalarUse
			}
		}
	}
	return closedInvalidUse
}
