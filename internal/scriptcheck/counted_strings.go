package scriptcheck

import (
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
)

// CountedStringSites permits a local record of request strings, or an object
// with a request-string prototype, to be used solely as a for-each source.
// A closed counting script can read and update scalar locals and branch. The
// record and the loop value cannot be read, passed, mutated, or captured.
func CountedStringSites(program *ast.Program) map[ast.Expression]bool {
	proof := stringCounter{
		locals:  make(map[unistring.String]bool),
		scalars: make(map[unistring.String]bool),
		sources: make(map[unistring.String]ast.Expression),
		sites:   make(map[ast.Expression]bool),
	}
	if !proof.statements(program.Body) {
		return nil
	}
	return proof.sites
}

type stringCounter struct {
	locals, scalars map[unistring.String]bool
	sources         map[unistring.String]ast.Expression
	sites           map[ast.Expression]bool
}

func (p *stringCounter) statements(body []ast.Statement) bool {
	for _, statement := range body {
		if !p.statement(statement) {
			return false
		}
	}
	return true
}

func (p *stringCounter) declare(target ast.BindingTarget) (*ast.Identifier, bool) {
	id, ok := target.(*ast.Identifier)
	if !ok || id.Name == "ctx" || id.Name == "Object" || p.locals[id.Name] {
		return nil, false
	}
	p.locals[id.Name] = true
	return id, true
}

func (p *stringCounter) bindings(list []*ast.Binding) bool {
	for _, binding := range list {
		id, ok := p.declare(binding.Target)
		if !ok {
			return false
		}
		if countedStringSource(binding.Initializer) {
			p.sources[id.Name] = binding.Initializer
		} else if binding.Initializer == nil || p.scalar(binding.Initializer) {
			p.scalars[id.Name] = true
		} else {
			return false
		}
	}
	return true
}

func countedStringSource(expr ast.Expression) bool {
	switch source := expr.(type) {
	case *ast.ObjectLiteral:
		for _, property := range source.Value {
			field, ok := property.(*ast.PropertyKeyed)
			if !ok || field.Computed || field.Kind != ast.PropertyKindValue || !requestString(field.Value) {
				return false
			}
			switch key := field.Key.(type) {
			case *ast.NumberLiteral:
			case *ast.StringLiteral:
				if forbiddenMember(key.Value.String()) || key.Value == "__iterator__" {
					return false
				}
			default:
				return false
			}
		}
		return len(source.Value) > 0
	case *ast.CallExpression:
		member, ok := source.Callee.(*ast.DotExpression)
		if !ok || member.Identifier.Name != "create" || len(source.ArgumentList) != 1 {
			return false
		}
		object, ok := member.Left.(*ast.Identifier)
		return ok && object.Name == "Object" && requestString(source.ArgumentList[0])
	}
	return false
}

func requestString(expr ast.Expression) bool {
	call, ok := expr.(*ast.CallExpression)
	if !ok || len(call.ArgumentList) != 0 {
		return false
	}
	// The zero-argument getters read a typed String or null. A context
	// attribute selected by name can instead contain a Java collection.
	_, stable := stableStringRead(call)
	return stable
}

func (p *stringCounter) statement(statement ast.Statement) bool {
	switch s := statement.(type) {
	case nil, *ast.EmptyStatement, *ast.BranchStatement:
		return true
	case *ast.VariableStatement:
		return p.bindings(s.List)
	case *ast.LexicalDeclaration:
		return p.bindings(s.List)
	case *ast.BlockStatement:
		return p.statements(s.List)
	case *ast.ExpressionStatement:
		return p.scalar(s.Expression)
	case *ast.IfStatement:
		return p.scalar(s.Test) && p.statement(s.Consequent) && p.statement(s.Alternate)
	case *ast.ForInStatement:
		id, ok := s.Source.(*ast.Identifier)
		if !s.Each || !ok || p.sources[id.Name] == nil {
			return false
		}
		var target ast.BindingTarget
		switch d := s.Into.(type) {
		case *ast.ForIntoVar:
			if d.Binding.Initializer != nil {
				return false
			}
			target = d.Binding.Target
		case *ast.ForDeclaration:
			if d.Initializer != nil || d.IsConst {
				return false
			}
			target = d.Target
		default:
			return false
		}
		if _, ok := p.declare(target); !ok {
			return false
		}
		p.sites[p.sources[id.Name]] = true
		return p.statement(s.Body)
	}
	return false
}

func (p *stringCounter) scalar(expr ast.Expression) bool {
	switch e := expr.(type) {
	case *ast.BooleanLiteral, *ast.NumberLiteral, *ast.StringLiteral, *ast.NullLiteral:
		return true
	case *ast.Identifier:
		return p.scalars[e.Name]
	case *ast.UnaryExpression:
		switch e.Operator {
		case token.INCREMENT, token.DECREMENT, token.NOT, token.MINUS, token.PLUS:
			return p.scalar(e.Operand)
		}
	case *ast.BinaryExpression:
		switch e.Operator {
		case token.PLUS, token.MINUS, token.MULTIPLY, token.STRICT_EQUAL, token.STRICT_NOT_EQUAL,
			token.LESS, token.GREATER, token.LESS_OR_EQUAL, token.GREATER_OR_EQUAL, token.LOGICAL_AND, token.LOGICAL_OR:
			return p.scalar(e.Left) && p.scalar(e.Right)
		}
	case *ast.AssignExpression:
		target, ok := e.Left.(*ast.Identifier)
		return ok && p.scalars[target.Name] && p.scalar(e.Right)
	}
	return false
}
