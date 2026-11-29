package scriptcheck

import (
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
)

// A finite site keeps the original constructor arguments and their evaluation
// order. Only the last argument varies. Every possible body is a source
// literal from the installed policy.
type FiniteFunction struct {
	Slot      *ast.Expression
	Arguments []ast.Expression
	Bodies    []*ast.StringLiteral
}

func (f FiniteFunction) LiteralArguments(body *ast.StringLiteral) []ast.Expression {
	args := append([]ast.Expression(nil), f.Arguments...)
	args[len(args)-1] = body
	return args
}

// CheckedBodies requires every alternative to have the same closed scalar
// contract as an immediate literal Function call.
func (f FiniteFunction) CheckedBodies() []ClosedValue {
	var result []ClosedValue
	for _, body := range f.Bodies {
		args := f.LiteralArguments(body)
		_, tree := closedConstructor(&ast.CallExpression{Callee: *f.Slot, ArgumentList: args})
		if tree == nil {
			return nil
		}
		c := ClosedValue{Body: tree}
		for _, a := range args {
			c.SourceArguments = append(c.SourceArguments, a.(*ast.StringLiteral).Value.String())
		}
		result = append(result, c)
	}
	return result
}

type finiteBinding struct {
	inputs   []ast.Expression
	function *ast.FunctionLiteral // non-nil only for a positional parameter
}
type finiteProof struct {
	helpers      map[unistring.String]*ast.FunctionLiteral
	directHelper map[*ast.Identifier]bool
	bindings     map[unistring.String]*finiteBinding
	allowed      map[*ast.Identifier]bool
	refs         map[unistring.String][]*ast.Identifier
	invalid      map[unistring.String]bool
	cache        map[sourceRead][]*ast.StringLiteral
	top          map[ast.Node]int
	replaces     map[ast.Expression]bool
	prefixEnd    int
}

type sourceRead struct {
	name      unistring.String
	statement int
}

// Only initializers in the unconditional prefix establish module-local source
// variables. Direct helper calls can supply parameters; escaping helpers,
// shadowed names, unknown writes, and unaccounted uses invalidate their proof.
func FiniteFunctionSites(p *ast.Program) map[*ast.CallExpression]FiniteFunction {
	if p == nil || p.File == nil || !strings.Contains(p.File.Source(), "Function") && !strings.Contains(p.File.Source(), "\\u") {
		return nil
	}
	s := finiteProof{
		bindings: map[unistring.String]*finiteBinding{}, allowed: map[*ast.Identifier]bool{},
		refs: map[unistring.String][]*ast.Identifier{}, invalid: map[unistring.String]bool{},
		cache: map[sourceRead][]*ast.StringLiteral{}, top: map[ast.Node]int{}, replaces: map[ast.Expression]bool{},
	}
	s.helpers = map[unistring.String]*ast.FunctionLiteral{}
	s.directHelper = map[*ast.Identifier]bool{}
	if !s.indexStatements(p) {
		return nil
	}
	s.initializers(p)
	for _, fn := range s.helpers {
		if fn.Generator || fn.Async || fn.ParameterList.Rest != nil {
			continue
		}
		for _, p := range fn.ParameterList.List {
			id, ok := p.Target.(*ast.Identifier)
			if ok && p.Initializer == nil && IsAbsentGlobal(id.Name.String()) {
				s.declare(id, fn)
			}
		}
	}
	sites := s.indexUses(p)
	if len(sites) == 0 {
		return nil
	}
	s.validateReferences(sites)
	result := map[*ast.CallExpression]FiniteFunction{}
	for _, c := range sites {
		slot, args := functionTarget(c.Callee)
		literal := true
		for _, arg := range args[:len(args)-1] {
			if _, ok := arg.(*ast.StringLiteral); !ok {
				literal = false
			}
		}
		if !literal {
			continue
		}
		if bodies := s.values(args[len(args)-1]); len(bodies) > 0 {
			result[c] = FiniteFunction{slot, args, bodies}
		}
	}
	return result
}

func (s *finiteProof) indexStatements(p *ast.Program) bool {
	for i, stmt := range p.Body {
		walkNodes(stmt, func(n ast.Node) bool {
			switch n.(type) {
			case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral:
				return false
			}
			s.top[n] = i + 1
			return true
		})
		if e, ok := stmt.(*ast.ExpressionStatement); ok {
			if assign, ok := e.Expression.(*ast.AssignExpression); ok && assign.Operator == token.ASSIGN {
				s.replaces[assign.Right] = true
			}
		}
		if d, ok := stmt.(*ast.FunctionDeclaration); ok {
			fn := d.Function
			if fn.Name == nil || !IsAbsentGlobal(fn.Name.Name.String()) || s.helpers[fn.Name.Name] != nil {
				return false
			}
			s.helpers[fn.Name.Name] = fn
			s.allowed[fn.Name] = true
			s.directHelper[fn.Name] = true
		}
	}
	return true
}

func (s *finiteProof) initializers(p *ast.Program) {
	for i, stmt := range p.Body {
		var bindings []*ast.Binding
		switch n := stmt.(type) {
		case *ast.EmptyStatement, *ast.FunctionDeclaration:
			continue
		case *ast.ExpressionStatement:
			switch n.Expression.(type) {
			case *ast.NullLiteral, *ast.StringLiteral:
				continue
			}
			return
		case *ast.VariableStatement:
			bindings = n.List
		case *ast.LexicalDeclaration:
			bindings = n.List
		default:
			return
		}
		for _, b := range bindings {
			id, ok := b.Target.(*ast.Identifier)
			if !ok || !IsAbsentGlobal(id.Name.String()) || !s.prefixValue(b.Initializer) {
				return
			}
			s.declare(id, nil)
			s.bindings[id.Name].inputs = append(s.bindings[id.Name].inputs, b.Initializer)
			s.replaces[b.Initializer] = true
		}
		s.prefixEnd = i + 1
	}
}

func (s *finiteProof) helperCall(n *ast.CallExpression) {
	id, ok := n.Callee.(*ast.Identifier)
	if !ok {
		return
	}
	fn := s.helpers[id.Name]
	if fn == nil {
		return
	}
	s.allowed[id] = true
	s.directHelper[id] = true
	for i, p := range fn.ParameterList.List {
		param, ok := p.Target.(*ast.Identifier)
		if !ok {
			continue
		}
		b := s.bindings[param.Name]
		if b == nil || b.function != fn {
			continue
		}
		if i >= len(n.ArgumentList) || hasSpreadArgument(n.ArgumentList) {
			s.invalid[param.Name] = true
			continue
		}
		b.inputs = append(b.inputs, n.ArgumentList[i])
	}
}

func (s *finiteProof) indexUses(p *ast.Program) []*ast.CallExpression {
	var sites []*ast.CallExpression
	globalAccess := false
	Walk(p, func(node ast.Node) {
		switch n := node.(type) {
		case *ast.Identifier:
			s.refs[n.Name] = append(s.refs[n.Name], n)
			switch n.Name {
			case "eval", "arguments", "globalThis":
				globalAccess = true
			}
		case *ast.ThisExpression, *ast.WithStatement:
			globalAccess = true
		case *ast.PropertyShort:
			s.invalid[n.Name.Name] = true
			switch n.Name.Name {
			case "eval", "arguments", "globalThis":
				globalAccess = true
			}
		case *ast.AssignExpression:
			if id, ok := n.Left.(*ast.Identifier); ok && n.Operator == token.ASSIGN {
				if b := s.bindings[id.Name]; b != nil {
					s.allowed[id] = true
					b.inputs = append(b.inputs, n.Right)
				}
			}
		case *ast.CallExpression:
			s.helperCall(n)
			if slot, args := functionTarget(n.Callee); slot != nil && len(args) > 0 {
				if _, literal := args[len(args)-1].(*ast.StringLiteral); !literal {
					sites = append(sites, n)
				}
			}
		}
	})
	if globalAccess {
		return nil
	}
	return sites
}

func (s *finiteProof) validateReferences(sites []*ast.CallExpression) {
	// Register recognized reads before checking complete reference sets. Any
	// identifier in another binding, destructuring target or unknown use stays
	// unaccounted and invalidates just that binding.
	for _, b := range s.bindings {
		for _, input := range b.inputs {
			s.markReads(input)
		}
	}
	for _, c := range sites {
		_, args := functionTarget(c.Callee)
		s.markReads(args[len(args)-1])
	}
	for name, refs := range s.refs {
		for _, ref := range refs {
			if !s.allowed[ref] {
				s.invalid[name] = true
			}
			if s.helpers[name] != nil && !s.directHelper[ref] {
				s.invalid[name] = true
			}
			if b := s.bindings[name]; b != nil && b.function != nil && (ref.Idx0() < b.function.Idx0() || ref.Idx0() >= b.function.Idx1()) {
				s.invalid[name] = true
			}
		}
	}
	for name, b := range s.bindings {
		if b.function != nil && s.invalid[b.function.Name.Name] {
			s.invalid[name] = true
		}
	}
}

func (s *finiteProof) declare(id *ast.Identifier, fn *ast.FunctionLiteral) {
	if s.bindings[id.Name] != nil {
		s.invalid[id.Name] = true
	}
	s.bindings[id.Name] = &finiteBinding{function: fn}
	s.allowed[id] = true
}

// A selector in the initializer prefix cannot call back into a policy helper
// before later variables have been initialized. Request getters and scalar
// comparisons leave the control-flow choice to Goja.
func (s *finiteProof) prefixValue(expr ast.Expression) bool {
	switch n := expr.(type) {
	case *ast.Identifier:
		return s.bindings[n.Name] != nil
	case *ast.StringLiteral:
		return true
	case *ast.ConditionalExpression:
		return finitePrefixTest(n.Test) && s.prefixValue(n.Consequent) && s.prefixValue(n.Alternate)
	}
	return false
}

func finitePrefixTest(expr ast.Expression) bool {
	switch n := expr.(type) {
	case *ast.StringLiteral, *ast.BooleanLiteral, *ast.NullLiteral, *ast.NumberLiteral:
		return true
	case *ast.BinaryExpression:
		return finitePrefixTest(n.Left) && finitePrefixTest(n.Right)
	case *ast.UnaryExpression:
		return n.Operator == token.NOT && finitePrefixTest(n.Operand)
	case *ast.CallExpression:
		if member, ok := n.Callee.(*ast.DotExpression); ok {
			root, ok := member.Left.(*ast.Identifier)
			if !ok || root.Name != "ctx" || !strings.HasPrefix(member.Identifier.Name.String(), "get") {
				return false
			}
			for _, a := range n.ArgumentList {
				if _, ok := a.(*ast.StringLiteral); !ok {
					return false
				}
			}
			return true
		}
		if id, ok := n.Callee.(*ast.Identifier); ok && id.Name == "String" && len(n.ArgumentList) == 1 {
			return finitePrefixTest(n.ArgumentList[0])
		}
	}
	return false
}

func (s *finiteProof) markReads(expr ast.Expression) {
	switch n := expr.(type) {
	case *ast.Identifier:
		s.allowed[n] = true
	case *ast.ConditionalExpression:
		s.markReads(n.Consequent)
		s.markReads(n.Alternate)
	}
}

// Union of actual string-literal nodes; cycles and nonliteral leaves give no
// proof. Memoization avoids expanding graphs of aliases. The number of
// distinct alternatives cannot exceed the number of literals in the policy.
func (s *finiteProof) values(expr ast.Expression) []*ast.StringLiteral {
	switch n := expr.(type) {
	case *ast.StringLiteral:
		return []*ast.StringLiteral{n}
	case *ast.ConditionalExpression:
		return unionFunctionBodies(s.values(n.Consequent), s.values(n.Alternate))
	case *ast.Identifier:
		b := s.bindings[n.Name]
		if b == nil || s.invalid[n.Name] || len(b.inputs) == 0 {
			return nil
		}
		read := sourceRead{name: n.Name}
		if b.function == nil {
			read.statement = s.top[n]
		}
		if v, ok := s.cache[read]; ok {
			return v
		}
		s.cache[read] = nil
		inputs := s.reaching(b.inputs, read.statement)
		if len(inputs) == 0 {
			return nil
		}
		choices := make([][]*ast.StringLiteral, 0, len(inputs))
		for _, input := range inputs {
			part := s.values(input)
			if len(part) == 0 {
				return nil
			}
			choices = append(choices, part)
		}
		v := unionFunctionBodies(choices...)
		s.cache[read] = v
		return v
	}
	return nil
}

// A direct top-level read cannot see later top-level statements or values
// overwritten by a completed unconditional assignment. A read from inside a
// helper may occur at any call. Helpers cannot execute in the initializer
// prefix. Within loops and branches we conservatively retain possible writes.
func (s *finiteProof) reaching(inputs []ast.Expression, statement int) []ast.Expression {
	if statement == 0 {
		return inputs
	}
	var last int
	for _, input := range inputs {
		at := s.top[input]
		if at > last && at < statement && s.replaces[input] {
			last = at
		}
	}
	var result []ast.Expression
	for _, input := range inputs {
		at := s.top[input]
		if at == 0 && statement > s.prefixEnd || at != 0 && at >= last && at <= statement {
			result = append(result, input)
		}
	}
	return result
}

func unionFunctionBodies(choices ...[]*ast.StringLiteral) []*ast.StringLiteral {
	var out []*ast.StringLiteral
	seen := map[unistring.String]bool{}
	for _, values := range choices {
		if len(values) == 0 {
			return nil
		}
		for _, x := range values {
			if !seen[x.Value] {
				seen[x.Value] = true
				out = append(out, x)
			}
		}
	}
	return out
}
