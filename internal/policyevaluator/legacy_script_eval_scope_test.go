package policyevaluator

import (
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/file"
	"github.com/dop251/goja/token"
	"github.com/mmarti42/port/internal/scriptcheck"
)

type evalScope struct {
	node       ast.Node
	function   bool
	nativeThis bool
	locals     map[string]bool
	constants  map[string]ast.Expression
}

// Only names relevant to recognizing a global eval reference need resolution.
// The Goja parser owns all parsing, escapes and token positions.
func referencesEval(p *ast.Program) bool {
	if len(p.Body) == 0 {
		return false
	}
	source := p.File.Source()
	if !strings.Contains(source, "eval") && !strings.Contains(source, "this") && !strings.Contains(source, "globalThis") && !strings.Contains(source, "\\") && !strings.Contains(source, "Function") {
		return false
	}
	a, nodes := evalScopes(p)
	sources := scriptcheck.ProveFunctionSources(p)
	for call, site := range scriptcheck.FiniteFunctionSites(p) {
		if sources[call.Callee] != nil {
			continue // A proven constant is more precise than the union of writes.
		}
		if a.binding("Function", (*site.Slot).Idx0()) == nil {
			for _, literal := range site.Bodies {
				if body := scriptcheck.LiteralFunctionBody(site.LiteralArguments(literal)); body != nil && referencesEval(body) {
					return true
				}
			}
		}
	}
	for _, node := range nodes {
		if !a.ignored[node] && a.isEvalReference(node) {
			return true
		}
		var target ast.Expression
		var args []ast.Expression
		switch n := node.(type) {
		case *ast.CallExpression:
			target, args = n.Callee, n.ArgumentList
		case *ast.NewExpression:
			target, args = n.Callee, n.ArgumentList
		}
		if id, ok := target.(*ast.Identifier); ok && id.Name == "Function" && a.binding("Function", id.Idx) == nil {
			if expr, ok := node.(ast.Expression); ok && sources[expr] != nil {
				args = sources[expr]
			}
			if body := scriptcheck.LiteralFunctionBody(args); body != nil && referencesEval(body) {
				return true
			}
		}
	}
	return false
}

func evalScopes(p *ast.Program) (evalAnalysis, []ast.Node) {
	var nodes []ast.Node
	a := evalAnalysis{scopes: []*evalScope{{node: p, function: true, nativeThis: true}}, ignored: map[ast.Node]bool{}}
	scriptcheck.Walk(p, func(n ast.Node) {
		nodes = append(nodes, n)
		switch n.(type) {
		case *ast.FunctionLiteral:
			a.scopes = append(a.scopes, &evalScope{node: n, function: true})
		case *ast.ArrowFunctionLiteral:
			a.scopes = append(a.scopes, &evalScope{node: n, function: true, nativeThis: true})
		case *ast.BlockStatement, *ast.CatchStatement, *ast.ClassLiteral, *ast.ForStatement, *ast.ForInStatement, *ast.ForOfStatement, *ast.SwitchStatement:
			a.scopes = append(a.scopes, &evalScope{node: n})
		}
	})
	for _, node := range nodes {
		a.recordDeclaration(node)
	}
	return a, nodes
}

type evalAnalysis struct {
	scopes       []*evalScope
	ignored      map[ast.Node]bool
	constantKeys map[ast.Expression]evalPropertyKey
}

type evalPropertyKey struct {
	value string
	known bool
}

// A source range avoids treating a member name (obj.eval), a parameter or
// a binding in a sibling function as the global JavaScript identifier.
func (a *evalAnalysis) inner(pos file.Idx, functionsOnly bool) *evalScope {
	best := a.scopes[0]
	for _, s := range a.scopes[1:] {
		if (!functionsOnly || s.function) && s.node.Idx0() <= pos && pos < s.node.Idx1() &&
			s.node.Idx0() >= best.node.Idx0() && s.node.Idx1() <= best.node.Idx1() {
			best = s
		}
	}
	return best
}

func (a *evalAnalysis) bind(expr ast.Expression, scope *evalScope) {
	switch n := expr.(type) {
	case *ast.Identifier:
		name := n.Name.String()
		if scope.locals == nil {
			scope.locals = map[string]bool{}
		}
		scope.locals[name] = true
		a.ignored[n] = true
	case *ast.ObjectPattern:
		for _, prop := range n.Properties {
			switch x := prop.(type) {
			case *ast.PropertyShort:
				a.ignored[x] = true
				a.bind(&x.Name, scope)
			case *ast.PropertyKeyed:
				a.bind(x.Value, scope)
			}
		}
		a.bind(n.Rest, scope)
	case *ast.ArrayPattern:
		for _, el := range n.Elements {
			a.bind(el, scope)
		}
		a.bind(n.Rest, scope)
	case *ast.AssignExpression:
		a.bind(n.Left, scope)
	}
}

func (a *evalAnalysis) bindList(list []*ast.Binding, scope *evalScope) {
	for _, binding := range list {
		a.bind(binding.Target, scope)
	}
}

func (a *evalAnalysis) recordDeclaration(n ast.Node) {
	switch x := n.(type) {
	case *ast.VariableStatement:
		a.bindList(x.List, a.inner(x.Idx0(), true))
	case *ast.ForLoopInitializerVarDeclList:
		a.bindList(x.List, a.inner(x.Idx0(), true))
	case *ast.ForIntoVar:
		a.bind(x.Binding.Target, a.inner(x.Idx0(), true))
	case *ast.LexicalDeclaration:
		scope := a.inner(x.Idx0(), false)
		a.bindList(x.List, scope)
		if x.Token == token.CONST {
			for _, b := range x.List {
				if id, ok := b.Target.(*ast.Identifier); ok {
					if scope.constants == nil {
						scope.constants = map[string]ast.Expression{}
					}
					scope.constants[id.Name.String()] = b.Initializer
				}
			}
		}
	case *ast.ForLoopInitializerLexicalDecl:
		a.bindList(x.LexicalDeclaration.List, a.inner(x.Idx0(), false))
	case *ast.ForDeclaration:
		a.bind(x.Target, a.inner(x.Idx0(), false))
	case *ast.CatchStatement:
		a.bind(x.Parameter, a.inner(x.Idx0(), false))
	case *ast.FunctionLiteral:
		scope := a.inner(x.ParameterList.Idx0(), true)
		if x.Name != nil {
			a.bind(x.Name, scope)
		}
		a.bindList(x.ParameterList.List, scope)
		a.bind(x.ParameterList.Rest, scope)
	case *ast.ArrowFunctionLiteral:
		scope := a.inner(x.ParameterList.Idx0(), true)
		a.bindList(x.ParameterList.List, scope)
		a.bind(x.ParameterList.Rest, scope)
	case *ast.FunctionDeclaration:
		if x.Function.Name != nil {
			a.bind(x.Function.Name, a.inner(x.Idx0()-1, false))
		}
	case *ast.ClassDeclaration:
		if x.Class.Name != nil {
			a.bind(x.Class.Name, a.inner(x.Idx0()-1, false))
		}
	case *ast.ClassLiteral:
		if x.Name != nil {
			a.bind(x.Name, a.inner(x.Idx0(), false))
		}
	case *ast.LabelledStatement:
		a.ignored[x.Label] = true
	case *ast.BranchStatement:
		a.ignored[x.Label] = true
	case *ast.PropertyKeyed:
		if !x.Computed {
			a.ignored[x.Key] = true
		}
	case *ast.MethodDefinition:
		if !x.Computed {
			a.ignored[x.Key] = true
		}
	case *ast.FieldDefinition:
		if !x.Computed {
			a.ignored[x.Key] = true
		}
	}
}

func (a *evalAnalysis) binding(name string, at file.Idx) *evalScope {
	var best *evalScope
	for _, scope := range a.scopes {
		if !scope.locals[name] || at < scope.node.Idx0() || at >= scope.node.Idx1() {
			continue
		}
		if best == nil || scope.node.Idx0() >= best.node.Idx0() && scope.node.Idx1() <= best.node.Idx1() {
			best = scope
		}
	}
	return best
}

func (a *evalAnalysis) isGlobal(expr ast.Expression) bool {
	seen := map[ast.Expression]bool{}
	for expr != nil && !seen[expr] {
		seen[expr] = true
		switch x := unoptional(expr).(type) {
		case *ast.Identifier:
			name := x.Name.String()
			s := a.binding(name, x.Idx)
			if s == nil {
				return name == "globalThis"
			}
			expr = s.constants[name]
		case *ast.ThisExpression:
			for _, s := range a.scopes {
				if s.function && !s.nativeThis && s.node.Idx0() <= x.Idx && x.Idx < s.node.Idx1() {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	return false
}

func (a *evalAnalysis) isEvalReference(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.Identifier:
		if x.Name.String() == "eval" && a.binding("eval", x.Idx) == nil {
			return true
		}
	case *ast.PropertyShort:
		if x.Name.Name.String() == "eval" && a.binding("eval", x.Name.Idx) == nil {
			return true
		}
	case *ast.Binding:
		if a.selectsEvalProperty(x.Target) && a.isGlobal(x.Initializer) {
			return true
		}
	case *ast.AssignExpression:
		if a.selectsEvalProperty(x.Left) && a.isGlobal(x.Right) {
			return true
		}
	case *ast.DotExpression:
		if x.Identifier.Name.String() == "eval" && a.isGlobal(x.Left) {
			return true
		}
	case *ast.BracketExpression:
		if key, ok := a.property(x.Member); ok && key == "eval" && a.isGlobal(x.Left) {
			return true
		}
	case *ast.CallExpression:
		if dot, ok := unoptional(x.Callee).(*ast.DotExpression); ok && dot.Identifier.Name.String() == "get" && len(x.ArgumentList) >= 2 {
			id, ok := unoptional(dot.Left).(*ast.Identifier)
			if ok && id.Name.String() == "Reflect" && a.binding("Reflect", id.Idx) == nil && a.isGlobal(x.ArgumentList[0]) {
				if key, ok := a.property(x.ArgumentList[1]); ok && key == "eval" {
					return true
				}
			}
		}
	}
	return false
}

func (a *evalAnalysis) selectsEvalProperty(v ast.Expression) bool {
	pattern, ok := v.(*ast.ObjectPattern)
	if !ok {
		return false
	}
	for _, p := range pattern.Properties {
		switch x := p.(type) {
		case *ast.PropertyShort:
			if x.Name.Name.String() == "eval" {
				return true
			}
		case *ast.PropertyKeyed:
			if x.Computed {
				if key, ok := a.property(x.Key); ok && key == "eval" {
					return true
				}
			} else {
				switch name := x.Key.(type) {
				case *ast.Identifier:
					if name.Name.String() == "eval" {
						return true
					}
				case *ast.StringLiteral:
					if name.Value.String() == "eval" {
						return true
					}
				}
			}
		}
	}
	return false
}

func unoptional(e ast.Expression) ast.Expression {
	switch x := e.(type) {
	case *ast.Optional:
		return unoptional(x.Expression)
	case *ast.OptionalChain:
		return unoptional(x.Expression)
	default:
		return e
	}
}

func (a *evalAnalysis) property(e ast.Expression) (string, bool) {
	switch x := e.(type) {
	case *ast.Identifier:
		if s := a.binding(x.Name.String(), x.Idx); s != nil {
			if v := s.constants[x.Name.String()]; v != nil {
				if a.constantKeys == nil {
					a.constantKeys = make(map[ast.Expression]evalPropertyKey)
				}
				if key, ok := a.constantKeys[v]; ok {
					return key.value, key.known
				}
				// A declaration can refer to itself; leave a provisional
				// unknown here until its initializer is resolved.
				a.constantKeys[v] = evalPropertyKey{}
				value, known := a.property(v)
				a.constantKeys[v] = evalPropertyKey{value, known}
				return value, known
			}
		}
	case *ast.StringLiteral:
		return x.Value.String(), true
	case *ast.TemplateLiteral:
		if x.Tag == nil && len(x.Expressions) == 0 && len(x.Elements) == 1 {
			return x.Elements[0].Parsed.String(), true
		}
	case *ast.BinaryExpression:
		if x.Operator == token.PLUS {
			left, okA := a.property(x.Left)
			right, okB := a.property(x.Right)
			if okA && okB && len(left)+len(right) <= len("eval") {
				return left + right, true
			}
		}
	}
	return "", false
}
