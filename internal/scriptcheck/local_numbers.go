package scriptcheck

import (
	"maps"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
)

// AnnotateLocalNumbers selects the Java box at reads and literal writes.
// Rhino's optimizer.Block assigns a primitive double register to a local if
// all definitions produce numbers and it is not live on function entry.
// The Java box is observable through Map.groupBy's intermediate map. Prove
// the class for ordinary function locals with straight-line or branching
// definitions. Leave other functions and nonliteral value producers alone.
func AnnotateLocalNumbers(program *ast.Program) {
	sites := make(map[ast.Expression]bool)
	Walk(program, func(node ast.Node) {
		var params *ast.ParameterList
		var body *ast.BlockStatement
		switch fn := node.(type) {
		case *ast.FunctionLiteral:
			if fn.Async || fn.Generator || fn.Name != nil && fn.Name.Name == "arguments" {
				return
			}
			params, body = fn.ParameterList, fn.Body
		case *ast.ArrowFunctionLiteral:
			if fn.Async {
				return
			}
			params = fn.ParameterList
			body, _ = fn.Body.(*ast.BlockStatement)
		}
		if body != nil && len(body.List) > 1 {
			numberFunction(params, body, sites)
		}
	})
	program.RhinoLocalNumbers = sites
}

type numberLocal struct {
	writes   []ast.Expression
	reads    []*ast.Identifier
	boxed    bool
	constant bool
}

type numberWrite struct {
	local *numberLocal
	value ast.Expression
}

type localFlow struct {
	locals map[unistring.String]*numberLocal
	writes []numberWrite
}
type definedLocals map[unistring.String]bool

func numberFunction(params *ast.ParameterList, body *ast.BlockStatement, sites map[ast.Expression]bool) {
	if params == nil || params.Rest != nil {
		return
	}
	arguments := definedLocals{}
	for _, param := range params.List {
		id, ok := param.Target.(*ast.Identifier)
		if !ok || param.Initializer != nil || id.Name == "arguments" {
			return
		}
		arguments[id.Name] = true
	}
	flow := localFlow{locals: make(map[unistring.String]*numberLocal)}
	// Only function-body declarations. Duplicate names or nested lexical
	// scopes can refer to a different cell, so leave those to the VM.
	for _, statement := range body.List {
		var bindings []*ast.Binding
		constant := false
		switch stmt := statement.(type) {
		case *ast.VariableStatement:
			bindings = stmt.List
		case *ast.LexicalDeclaration:
			bindings = stmt.List
			constant = stmt.Token == token.CONST
		}
		for _, binding := range bindings {
			id, ok := binding.Target.(*ast.Identifier)
			if !ok || id.Name == "arguments" || arguments[id.Name] || flow.locals[id.Name] != nil {
				return
			}
			flow.locals[id.Name] = &numberLocal{constant: constant}
		}
	}
	if len(flow.locals) == 0 {
		return
	}
	defined := definedLocals{}
	for i, statement := range body.List {
		switch stmt := statement.(type) {
		case *ast.VariableStatement:
			if !flow.bind(stmt.List, defined) {
				return
			}
		case *ast.LexicalDeclaration:
			if !flow.bind(stmt.List, defined) {
				return
			}
		case *ast.ReturnStatement:
			if i != len(body.List)-1 || !flow.read(stmt.Argument, defined) {
				return
			}
		default:
			if !flow.statement(statement, defined) {
				return
			}
		}
	}
	// In an acyclic function Block.typeFlow processes definitions in IR order.
	// A later wider definition does not revisit an earlier copy of that slot.
	for _, write := range flow.writes {
		if !flow.numeric(write.value) {
			write.local.boxed = true
		}
	}
	for _, local := range flow.locals {
		if !local.boxed {
			for _, read := range local.reads {
				sites[read] = true
			}
		}
		for _, value := range local.writes {
			recordNumberSites(value, !local.boxed, sites)
		}
	}
}

func (f *localFlow) bind(bindings []*ast.Binding, defined definedLocals) bool {
	for _, b := range bindings {
		if b.Initializer != nil && !f.write(b.Target.(*ast.Identifier), b.Initializer, defined) {
			return false
		}
	}
	return true
}

func (f *localFlow) write(id *ast.Identifier, value ast.Expression, defined definedLocals) bool {
	local := f.locals[id.Name]
	if local == nil || (local.constant && len(local.writes) > 0) || !f.read(value, defined) {
		return false
	}
	local.writes = append(local.writes, value)
	f.writes = append(f.writes, numberWrite{local, value})
	defined[id.Name] = true
	return true
}

func (f *localFlow) statement(statement ast.Statement, defined definedLocals) bool {
	switch s := statement.(type) {
	case nil, *ast.EmptyStatement:
		return true
	case *ast.ExpressionStatement:
		write, ok := s.Expression.(*ast.AssignExpression)
		if !ok || write.Operator != token.ASSIGN {
			return false
		}
		id, ok := write.Left.(*ast.Identifier)
		return ok && f.write(id, write.Right, defined)
	case *ast.BlockStatement:
		for _, stmt := range s.List {
			if !f.statement(stmt, defined) {
				return false
			}
		}
		return true
	case *ast.IfStatement:
		if !dynamicNumberTest(s.Test) || !f.read(s.Test, defined) {
			return false
		}
		alt := maps.Clone(defined)
		if !f.statement(s.Consequent, defined) || !f.statement(s.Alternate, alt) {
			return false
		}
		for name := range defined {
			if !alt[name] {
				delete(defined, name)
			}
		}
		return true
	}
	return false
}

// Restrict the split to dynamic tests: Rhino can fold a constant condition
// before analyzing its dead branch.
func dynamicNumberTest(e ast.Expression) bool {
	if _, ok := e.(*ast.Identifier); ok {
		return true
	}
	b, ok := e.(*ast.BinaryExpression)
	if !ok || !b.Comparison {
		return false
	}
	_, left := b.Left.(*ast.Identifier)
	_, right := b.Right.(*ast.Identifier)
	return left || right
}

func (f localFlow) read(e ast.Expression, defined definedLocals) bool {
	switch v := e.(type) {
	case nil, *ast.NumberLiteral, *ast.StringLiteral, *ast.BooleanLiteral, *ast.NullLiteral:
		return true
	case *ast.Identifier:
		if v.Name == "arguments" || v.Name == "eval" || v.Name == "With" {
			return false
		}
		if local := f.locals[v.Name]; local != nil {
			local.reads = append(local.reads, v)
			if !defined[v.Name] {
				local.boxed = true
			}
		}
		return true
	case *ast.UnaryExpression:
		switch v.Operator {
		case token.PLUS, token.MINUS, token.NOT, token.BITWISE_NOT:
			return f.read(v.Operand, defined)
		}
	case *ast.BinaryExpression:
		if (v.Operator == token.LOGICAL_AND || v.Operator == token.LOGICAL_OR) && !dynamicNumberTest(v.Left) {
			return false
		}
		return f.read(v.Left, defined) && f.read(v.Right, defined)
	case *ast.ArrayLiteral:
		for _, elem := range v.Value {
			if !f.read(elem, defined) {
				return false
			}
		}
		return true
	case *ast.BracketExpression:
		return f.read(v.Left, defined) && f.read(v.Member, defined)
	case *ast.DotExpression:
		return v.Identifier.Name != "eval" && v.Identifier.Name != "arguments" && f.read(v.Left, defined)
	case *ast.CallExpression:
		if !f.read(v.Callee, defined) {
			return false
		}
		for _, arg := range v.ArgumentList {
			if !f.read(arg, defined) {
				return false
			}
		}
		return true
	case *ast.ConditionalExpression:
		return dynamicNumberTest(v.Test) && f.read(v.Test, defined) && f.read(v.Consequent, defined) && f.read(v.Alternate, defined)
	}
	return false
}

func (f localFlow) numeric(e ast.Expression) bool {
	switch v := e.(type) {
	case *ast.NumberLiteral:
		switch v.Value.(type) {
		case int64, float64:
			return true
		}
	case *ast.Identifier:
		return f.locals[v.Name] != nil && !f.locals[v.Name].boxed
	case *ast.ConditionalExpression:
		return f.numeric(v.Consequent) && f.numeric(v.Alternate)
	case *ast.UnaryExpression:
		return v.Operator == token.PLUS || v.Operator == token.MINUS || v.Operator == token.BITWISE_NOT
	case *ast.BinaryExpression:
		switch v.Operator {
		case token.PLUS, token.LOGICAL_AND, token.LOGICAL_OR:
			return f.numeric(v.Left) && f.numeric(v.Right)
		case token.MINUS, token.MULTIPLY, token.SLASH, token.REMAINDER, token.EXPONENT,
			token.AND, token.OR, token.EXCLUSIVE_OR, token.SHIFT_LEFT, token.SHIFT_RIGHT, token.UNSIGNED_SHIFT_RIGHT:
			return true
		}
	}
	return false
}

func recordNumberSites(e ast.Expression, double bool, sites map[ast.Expression]bool) {
	switch n := e.(type) {
	case *ast.NumberLiteral:
		sites[n] = double
	case *ast.UnaryExpression:
		if _, literal := n.Operand.(*ast.NumberLiteral); literal && (n.Operator == token.MINUS || n.Operator == token.PLUS) {
			sites[n] = double || n.Operator == token.PLUS
		}
	case *ast.ConditionalExpression:
		recordNumberSites(n.Consequent, double, sites)
		recordNumberSites(n.Alternate, double, sites)
	}
}
