package scriptcheck

import (
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
	"github.com/mmarti42/port/internal/rhino"
)

// ClosedValue describes a verified constructor used as a first-class function.
type ClosedValue struct {
	Slot            *ast.Expression
	Body            *ast.Program
	SyntaxError     bool
	SyntaxLine      int
	SyntaxMessage   rhino.MessageID
	OrdinaryObject  bool
	SourceArguments []string
}

// A stored function can be observed through calls, strict identity and length.
// Certify its complete use before allowing it to escape the immediate call.
// This profile admits no mutation, object reflection, external calls or export.
func ClosedValueSites(p *ast.Program) map[ast.Expression]ClosedValue {
	if !strings.Contains(p.File.Source(), "Function") && !strings.Contains(p.File.Source(), "\\u") {
		return nil
	}
	sources := ProveFunctionSources(p)
	sites := checkedValueSites(p, sources)
	for expr, args := range sources {
		if site, ok := sites[expr]; ok {
			for _, arg := range args {
				site.SourceArguments = append(site.SourceArguments, arg.(*ast.StringLiteral).Value.String())
			}
			sites[expr] = site
		}
	}
	return sites
}

func checkedValueSites(p *ast.Program, sources StaticFunctionSources) map[ast.Expression]ClosedValue {
	if sites := pureFunctionObjects(p, sources); len(sites) != 0 {
		return sites
	}
	s := closedValueScope{names: map[string]closedUse{}, sites: map[ast.Expression]ClosedValue{}, sources: sources}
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

func (s *closedValueScope) caughtSyntax(n *ast.TryStatement) bool {
	if n.Catch == nil || n.Finally != nil || len(n.Body.List) == 0 {
		return false
	}
	id, ok := n.Catch.Parameter.(*ast.Identifier)
	if !ok {
		return false
	}
	first, ok := n.Body.List[0].(*ast.ExpressionStatement)
	if !ok {
		return false
	}
	slot, args := functionTarget(first.Expression)
	if slot == nil {
		return false
	}
	if normalized := s.sources[first.Expression]; normalized != nil {
		args = normalized
	}
	line, proven := knownFunctionSyntaxError(args)
	if !proven {
		return false
	}
	msg := functionSyntaxMessage(args, line)
	if !portableSyntaxCatch(n.Catch.Body, id, line, msg != rhino.UnknownMessage) {
		return false
	}
	for _, stmt := range n.Body.List[1:] {
		e, ok := stmt.(*ast.ExpressionStatement)
		if !ok || s.use(e.Expression) != closedScalarUse {
			return false
		}
	}
	s.sites[first.Expression] = ClosedValue{Slot: slot, SyntaxError: true, SyntaxLine: line, SyntaxMessage: msg}
	return true
}

type closedUse uint8

const (
	closedInvalidUse closedUse = iota
	closedScalarUse
	closedCallableUse
	closedFactoryUse
)

type closedValueScope struct {
	names   map[string]closedUse
	sites   map[ast.Expression]ClosedValue
	sources StaticFunctionSources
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
	if slot, body := s.sources.checked(expr); body != nil {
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
