package policyevaluator

import (
	"fmt"
	"reflect"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/mmarti42/port/internal/scriptcheck"
)

// Bind the actual request string only when its call was approved at publication.
func (state *scriptRuntime) installEvalResolver() {
	vm, ctx := state.vm, state.ctx
	syntaxError := vm.Get("SyntaxError")
	checkDynamicResult := func(value goja.Value) error {
		if goja.IsNull(value) || goja.IsUndefined(value) {
			return nil
		}
		_, object := value.(*goja.Object)
		_, symbol := value.(*goja.Symbol)
		if !object && !symbol && value.ExportType() != nil {
			switch value.ExportType().Kind() {
			case reflect.Bool, reflect.Float64, reflect.Int64, reflect.String:
				return nil
			}
		}
		ctx.err = fmt.Errorf("runtime eval must return a JavaScript primitive (boolean, number, string, null or undefined); convert a Ranger host value explicitly")
		return ctx.err
	}
	vm.SetEvalResolver(func(source goja.String, direct bool, marker *ast.Program) (*ast.Program, func(goja.Value) error, error) {
		site, ok := ctx.runtimeSites[marker]
		if !direct || !ok {
			return marker, nil, nil
		}
		text := source.String()
		if !source.StrictEquals(vm.ToValue(text)) {
			ctx.err = fmt.Errorf("unpaired UTF-16 in runtime source")
			return nil, nil, ctx.err
		}
		p, err := site.Resolve(text)
		if err != nil {
			if _, parseError := err.(parser.ErrorList); parseError || err == scriptcheck.ErrCallSpread {
				obj, _ := vm.New(syntaxError, vm.ToValue("invalid runtime eval source"))
				panic(obj)
			}
			ctx.err = fmt.Errorf("runtime eval: %w", err)
			return nil, nil, ctx.err
		}
		prepareRangerAST(p)
		if mayInspectIntrinsics(text) {
			state.ensureIntrinsics()
		}
		return p, checkDynamicResult, nil
	})
}
