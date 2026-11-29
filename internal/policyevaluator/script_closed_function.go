package policyevaluator

import (
	"errors"
	"strings"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/unistring"
	"github.com/mmarti42/port/internal/scriptcheck"
)

const closedConstructorBinding = "\x00RangerClosedConstructor"

// Compile independently of the policy's bindings. Replace only the callee
// lookup, so Goja still evaluates the actual arguments in the caller, in order.
func compileClosedFunctions(p *ast.Program) ([]*goja.Program, error) {
	source := p.File.Source()
	if !strings.Contains(source, "Function") && !strings.Contains(source, "\\u") {
		return nil, nil
	}
	var programs []*goja.Program
	scopes, nodes := evalScopes(p)
	for _, node := range nodes {
		call, ok := node.(*ast.CallExpression)
		if !ok {
			continue
		}
		slot, tree := scriptcheck.ClosedFunction(call)
		if tree == nil || scopes.binding("Function", (*slot).Idx0()) != nil {
			continue
		}
		body, err := goja.CompileAST(tree, false)
		if err != nil {
			return nil, err
		}
		original := *slot
		index := len(programs)
		programs = append(programs, body)
		*slot = &ast.CallExpression{
			Callee:          &ast.Identifier{Idx: original.Idx0(), Name: unistring.NewFromString(closedConstructorBinding)},
			LeftParenthesis: original.Idx0(), RightParenthesis: original.Idx1(),
			ArgumentList: []ast.Expression{original, &ast.NumberLiteral{Idx: original.Idx0(), Value: int64(index)}},
		}
	}
	return programs, nil
}

func (state *scriptRuntime) bindClosedConstructor(intrinsic goja.Value) {
	vm := state.vm
	fail := func() {
		state.ctx.err = errors.New("unsupported closed Function invocation")
		panic(vm.NewTypeError(state.ctx.err.Error()))
	}
	selectConstructor := vm.ToValue(func(call goja.FunctionCall) goja.Value {
		actual := call.Argument(0)
		if actual != intrinsic {
			return actual
		}
		key := call.Argument(1)
		if !goja.IsNumber(key) {
			fail()
		}
		i := key.ToInteger()
		if i < 0 || i >= int64(len(state.closedFunctions)) {
			fail()
		}
		program := state.closedFunctions[i]
		return vm.ToValue(func(goja.ConstructorCall) *goja.Object {
			return vm.ToValue(func(args goja.FunctionCall) goja.Value {
				for _, value := range args.Arguments {
					if !closedScalar(vm, value) {
						fail()
					}
				}
				// No Ranger bindings, shared objects or caller globals enter this
				// realm. Only the checked scalar AST can execute in it.
				isolated := goja.New()
				proto := isolated.Get("Function").ToObject(isolated).Get("prototype").ToObject(isolated)
				_ = proto.DefineDataProperty("constructor", goja.Undefined(), goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
				_ = isolated.Set("Function", goja.Undefined())
				_ = isolated.Set("eval", goja.Undefined())
				f, err := isolated.RunProgram(program)
				if err != nil {
					fail()
				}
				run, ok := goja.AssertFunction(f)
				if !ok {
					fail()
				}
				result, err := run(isolated.GlobalObject(), args.Arguments...)
				if err != nil || !closedScalar(vm, result) {
					fail()
				}
				return result
			}).ToObject(vm)
		})
	})
	_ = vm.GlobalObject().DefineDataProperty(closedConstructorBinding, selectConstructor, goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
}

func closedScalar(vm *goja.Runtime, value goja.Value) bool {
	return goja.IsUndefined(value) || goja.IsNull(value) || goja.IsNumber(value) || goja.IsString(value) ||
		value == vm.ToValue(true) || value == vm.ToValue(false)
}
