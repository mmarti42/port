package policyevaluator

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/unistring"
	"github.com/mmarti42/port/internal/rhino"
	"github.com/mmarti42/port/internal/scriptcheck"
)

const closedConstructorBinding = "\x00RangerClosedConstructor"

type compiledClosedFunction struct {
	body            *goja.Program
	factory         *goja.Program
	syntaxError     bool
	syntaxLine      int
	syntaxMessage   string
	resultUse       scriptcheck.ClosedResultUse
	sourceArguments []string
	alternatives    []compiledClosedFunction
}

// Compile independently of the policy's bindings. Replace only the callee
// lookup, so Goja still evaluates the actual arguments in the caller, in order.
func compileClosedFunctions(p *ast.Program, condition bool, locale rhino.MessageLocale) ([]compiledClosedFunction, error) {
	source := p.File.Source()
	if !strings.Contains(source, "Function") && !strings.Contains(source, "\\u") {
		return nil, nil
	}
	var programs []compiledClosedFunction
	var values map[ast.Expression]scriptcheck.ClosedValue
	var observed map[*ast.CallExpression]scriptcheck.ObservedFunction
	var finite map[*ast.CallExpression]scriptcheck.FiniteFunction
	if condition {
		values = scriptcheck.ClosedValueSites(p)
		observed = scriptcheck.ObservedFunctionResults(p)
		finite = scriptcheck.FiniteFunctionSites(p)
	}
	scopes, nodes := evalScopes(p)
	for _, node := range nodes {
		var slot *ast.Expression
		var tree *ast.Program
		var invalid bool
		var syntaxLine int
		var syntaxMessage string
		var use scriptcheck.ClosedResultUse
		var sourceArguments []string
		var alternatives []scriptcheck.ClosedValue
		if expr, ok := node.(ast.Expression); ok {
			if v, exists := values[expr]; exists {
				slot, tree = v.Slot, v.Body
				invalid, syntaxLine = v.SyntaxError, v.SyntaxLine
				syntaxMessage = locale.Text(v.SyntaxMessage)
				if v.SyntaxMessage != rhino.UnknownMessage && syntaxMessage == "" {
					return nil, errors.New("unsupported Rhino locale for syntax message")
				}
				sourceArguments = v.SourceArguments
			}
		}
		if slot == nil {
			call, ok := node.(*ast.CallExpression)
			if !ok {
				continue
			}
			// A certified value site below this call will be lowered in
			// its own right when visited.
			if _, exists := values[call.Callee]; exists {
				continue
			}
			if site, ok := observed[call]; ok {
				slot, tree, use = site.Slot, site.Body, site.Use
			} else if site, ok := finite[call]; ok {
				if alternatives = site.CheckedBodies(); len(alternatives) != 0 {
					slot = site.Slot
				}
			} else {
				slot, tree = scriptcheck.ClosedFunction(call)
			}
		}
		if slot == nil || scopes.binding("Function", (*slot).Idx0()) != nil {
			continue
		}
		compiled := compiledClosedFunction{syntaxError: invalid, syntaxLine: syntaxLine, syntaxMessage: syntaxMessage, resultUse: use, sourceArguments: sourceArguments}
		if len(alternatives) != 0 {
			for _, choice := range alternatives {
				item := compiledClosedFunction{sourceArguments: choice.SourceArguments}
				if err := item.compile(choice.Body); err != nil {
					return nil, err
				}
				compiled.alternatives = append(compiled.alternatives, item)
			}
		} else if !invalid {
			if err := compiled.compile(tree); err != nil {
				return nil, err
			}
		}
		original := *slot
		index := len(programs)
		programs = append(programs, compiled)
		*slot = &ast.CallExpression{
			Callee:          &ast.Identifier{Idx: original.Idx0(), Name: unistring.NewFromString(closedConstructorBinding)},
			LeftParenthesis: original.Idx0(), RightParenthesis: original.Idx1(),
			ArgumentList: []ast.Expression{original, &ast.NumberLiteral{Idx: original.Idx0(), Value: int64(index)}},
		}
	}
	return programs, nil
}

func (p *compiledClosedFunction) compile(tree *ast.Program) error {
	factory, err := compileFunctionFacade(tree)
	if err != nil {
		return err
	}
	p.factory = factory
	disambiguateFormals(tree)
	p.body, err = goja.CompileAST(tree, false)
	return err
}

func (p *compiledClosedFunction) selectArguments(vm *goja.Runtime, args []goja.Value) *compiledClosedFunction {
	if len(p.alternatives) != 0 {
		for i := range p.alternatives {
			if choice := p.alternatives[i].selectArguments(vm, args); choice != nil {
				return choice
			}
		}
		return nil
	}
	if p.sourceArguments != nil {
		if len(args) != len(p.sourceArguments) {
			return nil
		}
		for i, value := range args {
			if !goja.IsString(value) || !value.StrictEquals(vm.ToValue(p.sourceArguments[i])) {
				return nil
			}
		}
	}
	return p
}

// Rhino binds the last instance of a repeated parameter, including for a
// strict constructor body. The closed grammar cannot inspect arguments.
// Preserve all slots and only rename the inaccessible earlier bindings.
func disambiguateFormals(tree *ast.Program) {
	fn := tree.Body[0].(*ast.ExpressionStatement).Expression.(*ast.FunctionLiteral)
	seen := map[unistring.String]bool{}
	for i := len(fn.ParameterList.List) - 1; i >= 0; i-- {
		id := fn.ParameterList.List[i].Target.(*ast.Identifier)
		if seen[id.Name] {
			id.Name = unistring.NewFromString("\x00RangerShadowedParameter" + strconv.Itoa(i))
		} else {
			seen[id.Name] = true
		}
	}
}

// Compile an ordinary ECMAScript function with a lexical host callback.
// Its bytecode delegates only to the supplied checked body. Rhino exposes the
// original constructor source through Function.prototype.toString.
func compileFunctionFacade(tree *ast.Program) (*goja.Program, error) {
	fn := tree.Body[0].(*ast.ExpressionStatement).Expression.(*ast.FunctionLiteral)
	var actual, formal []string
	for i, param := range fn.ParameterList.List {
		actual = append(actual, param.Target.(*ast.Identifier).Name.String())
		formal = append(formal, fmt.Sprintf("p%d", i))
	}
	src := "(function(invoke){return function anonymous(" + strings.Join(formal, ",") + "){return invoke(arguments)}})"
	wrapper, err := parser.ParseFile(nil, "closed Function facade", src, 0, parser.WithDisableSourceMaps)
	if err != nil {
		return nil, err
	}
	outer := wrapper.Body[0].(*ast.ExpressionStatement).Expression.(*ast.FunctionLiteral)
	value := outer.Body.List[0].(*ast.ReturnStatement).Argument.(*ast.FunctionLiteral)
	body := tree.File.Source()[int(fn.Body.LeftBrace)+1 : int(fn.Body.RightBrace)-2]
	value.Source = "function anonymous(" + strings.Join(actual, ",") + ") {" + body + "\n}"
	return goja.CompileAST(wrapper, false)
}

func (state *scriptRuntime) bindClosedConstructor(intrinsic goja.Value) {
	vm := state.vm
	syntaxError := vm.Get("SyntaxError")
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
		site := &state.closedFunctions[i]
		return vm.ToValue(func(constructor goja.ConstructorCall) *goja.Object {
			program := site.selectArguments(vm, constructor.Arguments)
			if program == nil {
				fail()
			}
			if program.syntaxError {
				var args []goja.Value
				if program.syntaxMessage != "" {
					args = []goja.Value{vm.ToValue(program.syntaxMessage)}
				}
				exception, err := vm.New(syntaxError, args...)
				if err != nil {
					fail()
				}
				if program.syntaxLine > 0 {
					if err := exception.DefineDataProperty("lineNumber", vm.ToValue(program.syntaxLine), goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_TRUE); err != nil {
						fail()
					}
				}
				panic(exception)
			}
			invoke := vm.ToValue(func(frame goja.FunctionCall) goja.Value {
				argsObject := frame.Argument(0).ToObject(vm)
				count := int(argsObject.Get("length").ToInteger())
				args := make([]goja.Value, count)
				for i := range args {
					value := argsObject.Get(strconv.Itoa(i))
					if !closedScalar(vm, value) {
						fail()
					}
					args[i] = value
				}
				// No Ranger bindings, shared objects or caller globals enter this
				// realm. Only the checked scalar AST can execute in it.
				isolated := goja.New()
				proto := isolated.Get("Function").ToObject(isolated).Get("prototype").ToObject(isolated)
				_ = proto.DefineDataProperty("constructor", goja.Undefined(), goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
				_ = isolated.Set("Function", goja.Undefined())
				_ = isolated.Set("eval", goja.Undefined())
				f, err := isolated.RunProgram(program.body)
				if err != nil {
					fail()
				}
				run, ok := goja.AssertFunction(f)
				if !ok {
					fail()
				}
				result, err := run(isolated.GlobalObject(), args...)
				if err != nil {
					fail()
				}
				if record, ok := result.(*goja.Object); program.resultUse != 0 && ok {
					// The original object and its prototype stay in the isolated
					// VM. Return a scalar with the same observable type or truth
					// value for the verified operation in the caller.
					pristine := isolated.Get("Object").ToObject(isolated).Get("prototype")
					if record.ClassName() != "Object" || record.Prototype() != pristine {
						fail()
					}
					switch program.resultUse {
					case scriptcheck.ClosedResultType:
						// ECMAScript typeof null and typeof a plain object are "object".
						return goja.Null()
					case scriptcheck.ClosedResultTruth:
						return vm.ToValue(true)
					}
				}
				if !closedScalar(vm, result) {
					fail()
				}
				return result
			})
			factory, err := vm.RunProgram(program.factory)
			if err != nil {
				fail()
			}
			bind, ok := goja.AssertFunction(factory)
			if !ok {
				fail()
			}
			function, err := bind(goja.Undefined(), invoke)
			if err != nil {
				fail()
			}
			return function.ToObject(vm)
		})
	})
	_ = vm.GlobalObject().DefineDataProperty(closedConstructorBinding, selectConstructor, goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
}

func closedScalar(vm *goja.Runtime, value goja.Value) bool {
	return goja.IsUndefined(value) || goja.IsNull(value) || goja.IsNumber(value) || goja.IsString(value) ||
		value == vm.ToValue(true) || value == vm.ToValue(false)
}
