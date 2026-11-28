package policyevaluator

import (
	_ "embed"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
	"sync"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/file"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
)

//go:embed rhino_collections.js
var collectionSource string

var collectionCode = goja.MustCompile("ranger-collection-intrinsics", collectionSource, true)

func (c *scriptContext) installCollectionMethods() {
	vm := c.vm
	factory, err := vm.RunProgram(collectionCode)
	if err != nil {
		panic(err)
	}
	makeMethods, _ := goja.AssertFunction(factory)
	natives := make(map[*goja.Object]string)
	install := func(call goja.FunctionCall) goja.Value {
		target := call.Argument(0).ToObject(vm)
		name, length := call.Argument(1).String(), call.Argument(2)
		impl, _ := goja.AssertFunction(call.Argument(3))
		fn := vm.ToValue(func(args goja.FunctionCall) goja.Value {
			result, err := impl(args.This, args.Arguments...)
			if ex, ok := err.(*goja.Exception); ok {
				panic(ex.Value())
			}
			if err != nil {
				panic(err)
			}
			return result
		}).ToObject(vm)
		_ = fn.DefineDataProperty("name", vm.ToValue(name), goja.FLAG_FALSE, goja.FLAG_TRUE, goja.FLAG_FALSE)
		_ = fn.DefineDataProperty("length", length, goja.FLAG_FALSE, goja.FLAG_TRUE, goja.FLAG_FALSE)
		_ = fn.DefineDataProperty("arity", length, goja.FLAG_FALSE, goja.FLAG_TRUE, goja.FLAG_FALSE)
		_ = fn.DefineDataProperty("arguments", goja.Null(), goja.FLAG_TRUE, goja.FLAG_FALSE, goja.FLAG_FALSE)
		_ = target.DefineDataProperty(name, fn, goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_FALSE)
		natives[fn] = name
		return goja.Undefined()
	}
	unsupported := func(kind string) {
		c.err = fmt.Errorf("Map.groupBy: repeated %s key has ambiguous Rhino Java representation", kind)
		panic(vm.NewTypeError(c.err.Error()))
	}
	_, err = makeMethods(goja.Undefined(), vm.ToValue(install), vm.ToValue(c.groupKeyMode), vm.ToValue(unsupported))
	if err != nil {
		panic(err)
	}
	// Keep native method inspection from exposing the adapter source.
	proto := c.functionConstructor.Get("prototype").ToObject(vm)
	original, _ := goja.AssertFunction(proto.Get("toString"))
	wrapper := vm.ToValue(func(call goja.FunctionCall) goja.Value {
		if obj, ok := call.This.(*goja.Object); ok {
			if name, ok := natives[obj]; ok {
				return vm.ToValue("function " + name + "() {\n\t[native code]\n}\n")
			}
		}
		v, err := original(call.This)
		if ex, ok := err.(*goja.Exception); ok {
			panic(ex.Value())
		}
		if err != nil {
			panic(err)
		}
		return v
	}).ToObject(vm)
	_ = wrapper.DefineDataProperty("name", vm.ToValue("toString"), goja.FLAG_FALSE, goja.FLAG_TRUE, goja.FLAG_FALSE)
	_ = proto.DefineDataProperty("toString", wrapper, goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_FALSE)
}

// The incoming keys are inserted in a Java LinkedHashMap before NativeMap
// applies JS key equality. Repeated integer wrappers and concatenated strings
// can be distinct Java keys even though Goja exposes the same JS primitive.
// Only certify forms whose Java representation can be inferred.
type collectionSites func() map[file.Position]ast.Expression

func collectionCallSites(name, source string) collectionSites {
	return sync.OnceValue(func() map[file.Position]ast.Expression {
		sites := make(map[file.Position]ast.Expression)
		p, err := parser.ParseFile(nil, name, source, 0, parser.WithDisableSourceMaps)
		if err != nil {
			return sites
		}
		walkScriptNodes(p, func(n ast.Node) {
			if c, ok := n.(*ast.CallExpression); ok && len(c.ArgumentList) > 0 {
				sites[p.File.Position(int(c.LeftParenthesis)-p.File.Base())] = c.ArgumentList[0]
			}
		})
		return sites
	})
}

func callsEval(name, source string) bool {
	p, err := parser.ParseFile(nil, name, source, 0, parser.WithDisableSourceMaps)
	if err != nil {
		return false
	}
	return hasDirectEval(p)
}

func hasDirectEval(p *ast.Program) bool {
	found := false
	walkScriptNodes(p, func(n ast.Node) {
		if c, ok := n.(*ast.CallExpression); ok {
			if id, ok := c.Callee.(*ast.Identifier); ok && id.Name.String() == "eval" {
				found = true
			}
		}
	})
	return found
}

func walkScriptNodes(p *ast.Program, visit func(ast.Node)) {
	seen := map[ast.Node]bool{}
	var walk func(reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if v.IsNil() {
				return
			}
			if v.Kind() == reflect.Pointer {
				n, ok := v.Interface().(ast.Node)
				if !ok || seen[n] {
					return
				}
				seen[n] = true
				visit(n)
			}
			walk(v.Elem())
		case reflect.Slice:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i))
			}
		case reflect.Struct:
			if v.Type().PkgPath() != "github.com/dop251/goja/ast" {
				return
			}
			for i := 0; i < v.NumField(); i++ {
				if v.Field(i).CanInterface() {
					walk(v.Field(i))
				}
			}
		}
	}
	walk(reflect.ValueOf(p.Body))
}

func (c *scriptContext) groupKeyMode(source string) map[string]any {
	var input ast.Expression
	if p := c.activeProgram; p != nil && p.collectionSites != nil && !c.multiplePrograms {
		sites := p.collectionSites()
		for _, frame := range c.vm.CaptureCallStack(8, nil) {
			if src := frame.SrcName(); src != "<native>" && src != "ranger-collection-intrinsics" {
				input = sites[frame.Position()]
				break
			}
		}
	}
	str, num := classifyGroupCallback(source, input)
	return map[string]any{"string": str, "number": num != ""}
}

func classifyGroupCallback(source string, input ast.Expression) (string, string) {
	p, err := parser.ParseFile(nil, "group callback", "("+source+")", 0, parser.WithDisableSourceMaps)
	if err != nil || len(p.Body) != 1 {
		return "", ""
	}
	stmt, ok := p.Body[0].(*ast.ExpressionStatement)
	if !ok {
		return "", ""
	}
	var params *ast.ParameterList
	var expr ast.Expression
	var body *ast.BlockStatement
	switch f := stmt.Expression.(type) {
	case *ast.ArrowFunctionLiteral:
		params = f.ParameterList
		switch b := f.Body.(type) {
		case *ast.ExpressionBody:
			expr = b.Expression
		case *ast.BlockStatement:
			body = b
		}
	case *ast.FunctionLiteral:
		params = f.ParameterList
		body = f.Body
	default:
		return "", ""
	}
	if body != nil && len(body.List) == 1 {
		if r, ok := body.List[0].(*ast.ReturnStatement); ok {
			expr = r.Argument
		}
	}
	var item, index string
	for i, param := range params.List {
		if id, ok := param.Target.(*ast.Identifier); ok && param.Initializer == nil {
			if i == 0 {
				item = id.Name.String()
			} else if i == 1 {
				index = id.Name.String()
			}
		}
	}
	var classify func(ast.Expression) (string, string)
	classify = func(expr ast.Expression) (string, string) {
		switch n := expr.(type) {
		case *ast.StringLiteral:
			return "plain", ""
		case *ast.NumberLiteral:
			return "", "literal"
		case *ast.Identifier:
			if n.Name.String() == index {
				return "", "index"
			}
			if n.Name.String() == item && literalInput(input, "", false) {
				return "plain", "literal"
			}
		case *ast.DotExpression:
			if id, ok := n.Left.(*ast.Identifier); ok && id.Name.String() == item && n.Identifier.Name.String() == "length" && homogeneousLength(input) {
				return "", "length"
			}
			if id, ok := n.Left.(*ast.Identifier); ok && id.Name.String() == item && literalInput(input, n.Identifier.Name.String(), true) {
				return "plain", "literal"
			}
		case *ast.BracketExpression:
			if id, ok := n.Left.(*ast.Identifier); !ok || id.Name.String() != item {
				break
			}
			if k, ok := n.Member.(*ast.StringLiteral); ok && literalInput(input, k.Value.String(), true) {
				return "plain", "literal"
			}
			if k, ok := n.Member.(*ast.NumberLiteral); ok && literalInput(input, k.Literal, true) {
				return "plain", "literal"
			}
		case *ast.ConditionalExpression:
			s1, n1 := classify(n.Consequent)
			s2, n2 := classify(n.Alternate)
			if s1 != s2 {
				s1 = ""
			}
			if n1 != n2 || n1 != "literal" && n1 != "index" && n1 != "length" {
				n1 = ""
			}
			return s1, n1
		case *ast.BinaryExpression:
			switch n.Operator {
			case token.PLUS:
				if foldedRhinoLiteral(n) == "string" {
					return "plain", ""
				}
				if runtimeOperand(n.Left) || runtimeOperand(n.Right) {
					return "fresh", "arithmetic"
				}
				return "", "arithmetic"
			case token.MINUS, token.MULTIPLY, token.SLASH, token.REMAINDER, token.EXPONENT:
				return "", "arithmetic"
			case token.AND, token.OR, token.EXCLUSIVE_OR, token.SHIFT_LEFT, token.SHIFT_RIGHT, token.UNSIGNED_SHIFT_RIGHT:
				return "", "bitwise"
			}
		}
		return "", ""
	}
	return classify(expr)
}

// IRFactory.createBinary folds string/number addition and constant numeric
// subtraction, multiplication and division. An ordinary runtime string
// addition creates a fresh ConsString even when an operand is empty.
func foldedRhinoLiteral(expr ast.Expression) string {
	switch v := expr.(type) {
	case *ast.StringLiteral:
		return "string"
	case *ast.NumberLiteral:
		if _, bigint := v.Value.(*big.Int); !bigint {
			return "number"
		}
	case *ast.BinaryExpression:
		a, b := foldedRhinoLiteral(v.Left), foldedRhinoLiteral(v.Right)
		if a != "" && b != "" {
			if v.Operator == token.PLUS {
				if a == "string" || b == "string" {
					return "string"
				}
				return "number"
			}
			if a == "number" && b == "number" && (v.Operator == token.MINUS || v.Operator == token.MULTIPLY || v.Operator == token.SLASH) {
				return "number"
			}
		}
	}
	return ""
}

func runtimeOperand(expr ast.Expression) bool {
	switch expr.(type) {
	case *ast.Identifier, *ast.CallExpression, *ast.DotExpression, *ast.BracketExpression, *ast.BooleanLiteral, *ast.NullLiteral:
		return true
	}
	return false
}

func homogeneousLength(expr ast.Expression) bool {
	if _, ok := expr.(*ast.StringLiteral); ok {
		return true
	}
	items, ok := expr.(*ast.ArrayLiteral)
	if !ok || len(items.Value) == 0 {
		return false
	}
	first := reflect.TypeOf(items.Value[0])
	for _, v := range items.Value {
		if reflect.TypeOf(v) != first {
			return false
		}
		switch v.(type) {
		case *ast.ArrayLiteral, *ast.StringLiteral:
		default:
			return false
		}
	}
	return true
}

// Literal array elements and their own literal properties retain their Java
// key kinds. The call site is used to avoid trusting subsequently mutated
// arrays or making assumptions about an arbitrary callback's return value.
func literalInput(input ast.Expression, property string, field bool) bool {
	if _, ok := input.(*ast.StringLiteral); ok {
		return !field || property == "0"
	}
	items, ok := input.(*ast.ArrayLiteral)
	if !ok {
		return false
	}
	for _, value := range items.Value {
		if field {
			switch v := value.(type) {
			case *ast.ObjectLiteral:
				value = nil
				for _, p := range v.Value {
					k, ok := p.(*ast.PropertyKeyed)
					if !ok || k.Kind != ast.PropertyKindValue || k.Computed {
						return false
					}
					if key, ok := k.Key.(*ast.StringLiteral); ok && key.Value.String() == property {
						value = k.Value
					}
				}
			case *ast.StringLiteral:
				i, err := strconv.Atoi(property)
				if err != nil || i < 0 || i >= len([]rune(v.Value.String())) {
					return false
				}
				continue
			case *ast.ArrayLiteral:
				i, err := strconv.Atoi(property)
				if err != nil || i < 0 || i >= len(v.Value) {
					return false
				}
				value = v.Value[i]
			default:
				return false
			}
		}
		switch value.(type) {
		case *ast.StringLiteral, *ast.NumberLiteral, *ast.BooleanLiteral, *ast.NullLiteral:
		default:
			return false
		}
	}
	return true
}
