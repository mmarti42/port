package policyevaluator

import (
	_ "embed"
	"fmt"
	"math/big"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
	"github.com/mmarti42/port/internal/jtext"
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
		if kind == "builder" {
			c.err = fmt.Errorf("Map.groupBy: String.raw key uses Rhino Java StringBuilder identity")
		} else {
			c.err = fmt.Errorf("Map.groupBy: repeated %s key has ambiguous Rhino Java representation", kind)
		}
		panic(vm.NewTypeError(c.err.Error()))
	}
	equalFold := func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(equalFoldJavaText(scriptText(call.Argument(0)), scriptText(call.Argument(1))))
	}
	wellFormed := func(call goja.FunctionCall) goja.Value {
		s := call.Argument(0).(goja.String)
		if call.Argument(1).ToBoolean() {
			// Goja decodes UTF-16 to Unicode, replacing each unpaired unit with U+FFFD.
			return vm.ToValue(s.String())
		}
		return vm.ToValue(!jtext.HasUnpaired(scriptText(s)))
	}
	_, err = makeMethods(goja.Undefined(), vm.ToValue(install), vm.ToValue(vm.RhinoGroupIndex), vm.ToValue(c.groupRepresentation), vm.ToValue(unsupported), vm.ToValue(equalFold), vm.ToValue(roundRhinoFloat16), vm.ToValue(wellFormed))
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

// groupRepresentation gives each ConsString a private key for one groupBy call.
// The public keys retain ordinary JS comparison.
func (c *scriptContext) groupRepresentation() func(goja.FunctionCall) goja.Value {
	var identities map[any]*goja.Symbol
	return func(call goja.FunctionCall) goja.Value {
		key := call.Argument(0)
		if class, id := goja.RhinoGroupText(key); class != "" {
			if id == nil {
				return c.vm.ToValue(class)
			}
			if identities == nil {
				identities = make(map[any]*goja.Symbol)
			}
			if identities[id] == nil {
				identities[id] = goja.NewSymbol("")
			}
			return identities[id]
		}
		return c.vm.ToValue(goja.RhinoNumberClass(key))
	}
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
