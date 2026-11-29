package scriptcheck

import (
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
)

// StaticFunctionSources contains literal arguments proven before any request
// statement. The original call expressions and runtime evaluations stay intact.
type StaticFunctionSources map[ast.Expression][]ast.Expression

func functionTarget(expr ast.Expression) (*ast.Expression, []ast.Expression) {
	var target *ast.Expression
	var args []ast.Expression
	switch v := expr.(type) {
	case *ast.CallExpression:
		target, args = &v.Callee, v.ArgumentList
	case *ast.NewExpression:
		target, args = &v.Callee, v.ArgumentList
	default:
		return nil, nil
	}
	id, ok := (*target).(*ast.Identifier)
	if !ok || id.Name != "Function" {
		return nil, nil
	}
	return target, args
}

func (s StaticFunctionSources) checked(expr ast.Expression) (*ast.Expression, *ast.Program) {
	args, ok := s[expr]
	if !ok {
		return closedConstructor(expr)
	}
	target, _ := functionTarget(expr)
	_, body := closedConstructor(&ast.CallExpression{Callee: *target, ArgumentList: args})
	if body == nil {
		return nil, nil
	}
	return target, body
}

// Bindings must be initialized by the unconditional, side-effect-free prefix.
// Every occurrence of a bound name must be its declaration or a checked read.
// A second binding, write, delayed initializer or global-object observation
// invalidates the proof. Only string literals, aliases and their + are folded.
func ProveFunctionSources(p *ast.Program) StaticFunctionSources {
	if p == nil || p.File == nil || !strings.Contains(p.File.Source(), "Function") && !strings.Contains(p.File.Source(), "\\u") {
		return nil
	}
	st := sourceProof{values: map[string]string{}, allowed: map[*ast.Identifier]bool{}, limit: len(p.File.Source())}
	var occupied int
prefix:
	for _, stmt := range p.Body {
		var list []*ast.Binding
		switch v := stmt.(type) {
		case *ast.EmptyStatement:
			continue
		case *ast.ExpressionStatement:
			switch v.Expression.(type) {
			case *ast.StringLiteral, *ast.NullLiteral:
				continue
			}
			break prefix
		case *ast.VariableStatement:
			list = v.List
		case *ast.LexicalDeclaration:
			list = v.List
		default:
			break prefix
		}
		for _, b := range list {
			id, ok := b.Target.(*ast.Identifier)
			if !ok || !IsAbsentGlobal(id.Name.String()) {
				break prefix
			}
			v, ok := st.text(b.Initializer, nil)
			if !ok {
				break prefix
			}
			if _, exists := st.values[id.Name.String()]; exists {
				return nil
			}
			occupied += len(v)
			if occupied > st.limit {
				return nil
			}
			st.values[id.Name.String()] = v
			st.allowed[id] = true
		}
	}
	result := StaticFunctionSources{}
	dependencies := map[ast.Expression]map[string]bool{}
	Walk(p, func(node ast.Node) {
		expr, ok := node.(ast.Expression)
		if !ok {
			return
		}
		target, args := functionTarget(expr)
		if target == nil {
			return
		}
		normalized := make([]ast.Expression, len(args))
		used := map[string]bool{}
		var derived bool
		for i, arg := range args {
			if lit, ok := arg.(*ast.StringLiteral); ok {
				normalized[i] = lit
				continue
			}
			v, ok := st.text(arg, used)
			if !ok {
				return
			}
			normalized[i] = &ast.StringLiteral{Value: unistring.NewFromString(v)}
			derived = true
		}
		if derived {
			result[expr] = normalized
			dependencies[expr] = used
		}
	})
	if len(result) == 0 {
		return nil
	}
	valid := true
	unsafeNames := map[string]bool{}
	Walk(p, func(node ast.Node) {
		switch n := node.(type) {
		case *ast.Identifier:
			name := n.Name.String()
			if _, bound := st.values[name]; bound && !st.allowed[n] {
				unsafeNames[name] = true
			}
			if name == "globalThis" || name == "eval" {
				valid = false
			}
		case *ast.PropertyShort:
			name := n.Name.Name.String()
			if _, bound := st.values[name]; bound {
				unsafeNames[name] = true
			}
			if name == "globalThis" || name == "eval" {
				valid = false
			}
		case *ast.ThisExpression, *ast.WithStatement:
			valid = false
		}
	})
	for expr, names := range dependencies {
		for name := range names {
			if !valid || unsafeNames[name] {
				delete(result, expr)
				break
			}
		}
	}
	return result
}

type sourceProof struct {
	values  map[string]string
	allowed map[*ast.Identifier]bool
	limit   int
}

func (s sourceProof) text(expr ast.Expression, used map[string]bool) (string, bool) {
	var text strings.Builder
	if !s.appendText(&text, expr, used) {
		return "", false
	}
	return text.String(), true
}

func (s sourceProof) appendText(text *strings.Builder, expr ast.Expression, used map[string]bool) bool {
	var v string
	switch n := expr.(type) {
	case *ast.StringLiteral:
		v = n.Value.String()
		if unistring.NewFromString(v) != n.Value {
			return false
		}
	case *ast.Identifier:
		var ok bool
		name := n.Name.String()
		v, ok = s.values[name]
		if !ok {
			return false
		}
		s.allowed[n] = true
		if used != nil {
			used[name] = true
		}
	case *ast.BinaryExpression:
		return n.Operator == token.PLUS && s.appendText(text, n.Left, used) && s.appendText(text, n.Right, used)
	default:
		return false
	}
	if len(v) > s.limit-text.Len() {
		return false
	}
	text.WriteString(v)
	return true
}
