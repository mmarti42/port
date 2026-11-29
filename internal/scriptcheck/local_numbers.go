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
// supported local definitions, activation objects and counted loops. Leave
// unproven classes to the VM's existing grouping diagnostic.
func AnnotateLocalNumbers(program *ast.Program) {
	sites := make(map[ast.Expression]bool)
	topLevel := map[ast.Node]bool{}
	walkNodes(program.Body, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral:
			topLevel[n] = true
			return false
		}
		return true
	})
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
		if body != nil && len(body.List) > 0 {
			_, arrow := node.(*ast.ArrowFunctionLiteral)
			if !topLevel[node] || requiresNumberActivation(body, arrow) {
				boxLocalLiterals(body, sites)
			} else {
				numberFunction(params, body, sites)
			}
		}
	})
	program.RhinoLocalNumbers = sites
}

// Rhino Optimizer.optimize visits the direct functions of the script. Its
// optimizeFunction skips functions with an activation object. A nested
// function requires that object even if it never captures or executes.
func requiresNumberActivation(body *ast.BlockStatement, arrow bool) bool {
	for _, stmt := range body.List {
		expr, ok := stmt.(*ast.ExpressionStatement)
		if !ok {
			break
		}
		lit, ok := expr.Expression.(*ast.StringLiteral)
		if !ok {
			break
		}
		if lit.Value == "use strict" {
			return true
		}
	}
	activation := false
	walkNodes(body.List, func(n ast.Node) bool {
		if activation {
			return false
		}
		switch v := n.(type) {
		case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral, *ast.WithStatement:
			activation = true
		case *ast.Identifier:
			if !arrow && v.Name == "arguments" {
				activation = true
			}
		case *ast.DotExpression:
			activation = !arrow && v.Identifier.Name == "arguments"
		case *ast.PropertyShort:
			activation = !arrow && v.Name.Name == "arguments"
		case *ast.PropertyKeyed:
			key, ok := v.Key.(*ast.StringLiteral)
			activation = !arrow && !v.Computed && ok && key.Value == "arguments"
		}
		return !activation
	})
	return activation
}

// A boxed slot retains the producer's class. Only annotate literal writes
// owned by this function; captured variables are assigned by ordinary JS.
func boxLocalLiterals(body *ast.BlockStatement, sites map[ast.Expression]bool) {
	locals := map[unistring.String]bool{}
	for _, stmt := range body.List {
		var list []*ast.Binding
		switch d := stmt.(type) {
		case *ast.LexicalDeclaration:
			list = d.List
		case *ast.VariableStatement:
			list = d.List
		}
		for _, binding := range list {
			if id, ok := binding.Target.(*ast.Identifier); ok {
				locals[id.Name] = true
			}
		}
	}
	walkNodes(body.List, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral:
			return false
		case *ast.Binding:
			if _, ok := v.Target.(*ast.Identifier); ok {
				recordNumberSites(v.Initializer, false, sites)
			}
		case *ast.AssignExpression:
			if id, ok := v.Left.(*ast.Identifier); ok && v.Operator == token.ASSIGN && locals[id.Name] {
				recordNumberSites(v.Right, false, sites)
			}
		}
		return true
	})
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
	// var declarations in for headers belong to this function. Accept unique
	// names only; lexical headers may have a separate cell per iteration.
	valid := true
	walkNodes(body.List, func(node ast.Node) bool {
		if header, ok := node.(*ast.ForLoopInitializerVarDeclList); ok {
			for _, b := range header.List {
				id, ok := b.Target.(*ast.Identifier)
				if !ok || id.Name == "arguments" || arguments[id.Name] || flow.locals[id.Name] != nil {
					valid = false
					return false
				}
				flow.locals[id.Name] = &numberLocal{}
			}
		}
		return true
	})
	if !valid {
		return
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
		if inc, ok := s.Expression.(*ast.UnaryExpression); ok {
			return f.increment(inc, defined)
		}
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
		if truth, known := constantNumberTest(s.Test); known {
			if truth {
				return f.statement(s.Consequent, defined)
			}
			return f.statement(s.Alternate, defined)
		}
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
	case *ast.ForStatement:
		switch h := s.Initializer.(type) {
		case nil:
		case *ast.ForLoopInitializerVarDeclList:
			if !f.bind(h.List, defined) {
				return false
			}
		case *ast.ForLoopInitializerExpression:
			if !f.statement(&ast.ExpressionStatement{Expression: h.Expression}, defined) {
				return false
			}
		default:
			return false
		}
		return f.loop(s.Test, s.Body, s.Update, defined)
	case *ast.WhileStatement:
		return f.loop(s.Test, s.Body, nil, defined)
	}
	return false
}

func (f *localFlow) increment(v *ast.UnaryExpression, defined definedLocals) bool {
	id, ok := v.Operand.(*ast.Identifier)
	if !ok || (v.Operator != token.INCREMENT && v.Operator != token.DECREMENT) {
		return false
	}
	local := f.locals[id.Name]
	if local == nil || local.constant || !f.read(id, defined) {
		return false
	}
	f.writes = append(f.writes, numberWrite{local, v})
	return true
}

// A loop body can run zero times. IRFactory places the condition after the
// body and update. Block.typeFlow only revisits earlier blocks when the
// condition widens a variable's type. Reading the condition or incrementing
// an already initialized counter leaves that type unchanged.
func (f *localFlow) loop(test ast.Expression, body ast.Statement, update ast.Expression, defined definedLocals) bool {
	inside := maps.Clone(defined)
	if cmp, ok := test.(*ast.BinaryExpression); ok && cmp.Comparison {
		for _, side := range []ast.Expression{cmp.Left, cmp.Right} {
			if inc, ok := side.(*ast.UnaryExpression); ok && (inc.Operator == token.INCREMENT || inc.Operator == token.DECREMENT) {
				id, simple := inc.Operand.(*ast.Identifier)
				if !simple || !defined[id.Name] || !f.increment(inc, inside) {
					return false
				}
			} else if !f.read(side, inside) {
				return false
			}
		}
	} else if !dynamicNumberTest(test) || !f.read(test, inside) {
		return false
	}
	if !f.statement(body, inside) {
		return false
	}
	return update == nil || f.statement(&ast.ExpressionStatement{Expression: update}, inside)
}

// IRFactory.isAlwaysDefinedBoolean folds boolean, null and number literals.
func constantNumberTest(e ast.Expression) (truth, known bool) {
	switch v := e.(type) {
	case *ast.BooleanLiteral:
		return v.Value, true
	case *ast.NullLiteral:
		return false, true
	case *ast.NumberLiteral:
		switch n := v.Value.(type) {
		case int64:
			return n != 0, true
		case float64:
			return n != 0, true
		}
	}
	return false, false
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
		return v.Operator == token.PLUS || v.Operator == token.MINUS || v.Operator == token.BITWISE_NOT || v.Operator == token.INCREMENT || v.Operator == token.DECREMENT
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
