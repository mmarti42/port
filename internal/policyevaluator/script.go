package policyevaluator

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/scriptcheck"
)

// RangerScriptConditionEvaluator uses the first condition value as a JavaScript
// program. Compilation is reusable, while request state belongs to one runtime.
type scriptCondition struct {
	program   *compiledScript
	needsJSON bool
	invert    bool
}
type conditionMatcher func(model.AccessRequest) (bool, error)
type conditions []conditionMatcher

// ConditionScript mirrors getScript and the template evaluator's reverseResult.
func ConditionScript(def model.ConditionDef, values []string) (source string, invert bool) {
	if len(values) == 0 || model.JavaBlank(values[0]) {
		return "", false
	}
	source = values[0]
	if def.Evaluator == templateEvaluator {
		invert = strings.EqualFold(source, "no") || strings.EqualFold(source, "false")
		source = def.EvaluatorOptions["scriptTemplate"]
	}
	return model.JavaTrim(source), invert
}

func compileConditions(raw []model.Condition, s *ServiceSchema) (conditions, error) {
	if s.disableCustomConditions {
		return nil, nil
	}
	var result conditions
	for _, c := range raw {
		def, ok := s.conditions[c.Type]
		if !ok {
			return nil, fmt.Errorf("undeclared condition %q", c.Type)
		}
		if IsStandardCondition(def.Evaluator) {
			m, err := compileStandardCondition(def, c.Values)
			if err != nil {
				return nil, fmt.Errorf("condition %s: %w", c.Type, err)
			}
			result = append(result, m)
			continue
		}
		source, reverse := ConditionScript(def, c.Values)
		if model.JavaBlank(source) {
			if reverse {
				result = append(result, func(model.AccessRequest) (bool, error) { return false, nil })
			}
			continue
		}
		program, err := compileScript(c.Type, source)
		if err != nil {
			return nil, fmt.Errorf("compile %s: %w", c.Type, err)
		}
		script := scriptCondition{program: program, needsJSON: jsonVariables.MatchString(source), invert: reverse}
		if value := def.EvaluatorOptions["enableJsonCtx"]; value != "" {
			script.needsJSON = strings.EqualFold(value, "true")
		}
		result = append(result, func(r model.AccessRequest) (bool, error) {
			got, err := runScript(script, r)
			return got != script.invert, err
		})
	}
	return result, nil
}

// Java installs its array extension only when the script uses the method.
type compiledScript struct {
	code              *goja.Program
	inspectIntrinsics bool
	collectionSites   collectionSites
	runtimeSites      map[*ast.Program]scriptcheck.RuntimeSite
}

func compileScript(name, source string) (*compiledScript, error) {
	return compileScriptWith(name, source, nil)
}

func mayCallEval(source string) bool {
	return strings.Contains(source, "eval") || strings.Contains(source, "\\u")
}

func compileScriptWith(name, source string, checker *scriptcheck.Checker) (*compiledScript, error) {
	source = PrepareScript(source)
	if strings.Contains(source, ".intersects(") {
		source = `if (!Array.prototype.intersects) Object.defineProperty(Array.prototype, 'intersects', {
		  value: function(other) {
		    return other != null && this.some(function(value) { return other.indexOf(value) !== -1; });
		  }
		});` + source
	}
	// Ranger's outer script preamble ends with an assignment of null. Rhino
	// returns that value when the user's program contains only declarations.
	source = "null;\n" + source
	var code *goja.Program
	var err error
	if checker != nil || mayCallEval(source) || strings.Contains(source, "...") {
		p, parseErr := checker.ParseStatic(name, source)
		if parseErr != nil {
			return nil, parseErr
		}
		if p == nil {
			return &compiledScript{}, nil
		}
		if checker == nil && hasDirectEval(p) {
			checker = scriptcheck.New(true)
		}
		if checker != nil {
			if err := checker.Validate(p, true); err != nil {
				return nil, err
			}
		}
		code, err = compileRangerAST(p)
	} else {
		code, err = compileHostComparisons(name, source)
		if err != nil {
			if p, parseErr := checker.ParseStatic(name, source); p == nil && parseErr == nil {
				return &compiledScript{}, nil
			}
		}
	}
	if err != nil {
		return nil, err
	}
	res := &compiledScript{code: code, inspectIntrinsics: mayInspectIntrinsics(source), collectionSites: collectionCallSites(name, source)}
	if checker != nil {
		res.runtimeSites = checker.RuntimeSites()
	}
	return res, nil
}

func (c conditions) match(r model.AccessRequest) (bool, error) {
	for _, test := range c {
		matched, err := test(r)
		if err != nil || !matched {
			return false, err
		}
	}
	return true, nil
}

// scriptContext exposes the implemented methods of RangerRequestScriptEvaluator.
// An absent Ranger binding is an implementation error even if the script catches
// a JavaScript exception. An authorization result cannot depend on that absence.
type scriptContext struct {
	activeProgram       *compiledScript
	multiplePrograms    bool
	functionConstructor *goja.Object
	methods             map[string]goja.Value
	wrapped             map[string]goja.Value
	vm                  *goja.Runtime
	err                 error
	result              bool
	runtimeSites        map[*ast.Program]scriptcheck.RuntimeSite
}

func (c *scriptContext) Get(key string) goja.Value {
	if key == "result" {
		return c.vm.ToValue(c.result)
	}
	if fn := c.wrapped[key]; fn != nil {
		return fn
	}
	if f, ok := c.methods[key]; ok {
		call, _ := goja.AssertFunction(f)
		var stable goja.Value
		fn := c.vm.ToValue(func(args goja.FunctionCall) goja.Value {
			v, err := call(args.This, args.Arguments...)
			if err != nil {
				panic(err)
			}
			if _, ok := v.(goja.String); !ok {
				return v
			}
			switch key {
			case "getUser", "getAction", "getClientType", "getClientIPAddress", "getSessionId", "getRequestData", "getCurrentTagType":
				if stable == nil {
					stable = scriptString(c.vm, scriptText(v))
				}
				return stable
			}
			return scriptString(c.vm, scriptText(v))
		})
		c.wrapped[key] = fn
		return fn
	}
	c.err = fmt.Errorf("unsupported Ranger script binding ctx.%s", key)
	panic(c.vm.NewTypeError(c.err.Error()))
}

func (c *scriptContext) Set(key string, val goja.Value) bool {
	if key != "result" {
		return false
	}
	c.setResult(val)
	return true
}
func (c *scriptContext) setResult(v goja.Value) {
	if v == nil || v.ExportType() != reflect.TypeFor[bool]() {
		panic(c.vm.NewTypeError("setResult requires a boolean"))
	}
	c.result = v.ToBoolean()
}
func (c *scriptContext) Has(key string) bool    { _, ok := c.methods[key]; return ok || key == "result" }
func (c *scriptContext) Delete(key string) bool { return false }
func (c *scriptContext) Keys() []string         { return slices.Sorted(maps.Keys(c.methods)) }

func runScript(script scriptCondition, request model.AccessRequest) (bool, error) {
	value, result, err := runProgram(script.program, request, script.needsJSON)
	if err != nil {
		return false, err
	}
	if value != nil && value.ExportType() == reflect.TypeFor[bool]() {
		return value.ToBoolean(), nil
	}
	return result, nil
}

type scriptRuntime struct {
	vm                  *goja.Runtime
	ctx                 *scriptContext
	needsJSON           bool
	objectPrototype     *goja.Object
	intrinsicsInstalled bool
}

func runProgram(program *compiledScript, request model.AccessRequest, needsJSON bool) (goja.Value, bool, error) {
	state, err := newScriptRuntime(request, needsJSON)
	if err != nil {
		return nil, false, err
	}
	return state.run(program)
}
func newScriptRuntime(request model.AccessRequest, needsJSON bool) (*scriptRuntime, error) {
	// RangerAccessRequestWrapper.getReadOnlyCopy returns the underlying
	// request. Script conditions therefore see its original access type.
	if request.ScriptAccessType != nil {
		request.AccessType = *request.ScriptAccessType
	}
	vm := goja.New()
	installScriptJSONCodec(vm)
	vm.EnableJSR223Bindings()
	_ = vm.Set(hostEqualityBinding, func(call goja.FunctionCall) goja.Value {
		left, right := call.Argument(0), call.Argument(1)
		if a, ok := left.(*goja.Object); ok {
			if b, ok := right.(*goja.Object); ok {
				x, y := a.HostBindingValue(), b.HostBindingValue()
				if x != nil && y != nil && !goja.IsUndefined(x) && !goja.IsUndefined(y) {
					return vm.ToValue(x.StrictEquals(y))
				}
			}
		}
		return vm.ToValue(left.Equals(right))
	})
	ctx := &scriptContext{vm: vm, wrapped: map[string]goja.Value{}}
	_ = vm.Set(hostIdentityBinding, func(call goja.FunctionCall) goja.Value {
		left, right := call.Argument(0), call.Argument(1)
		a, aObject := left.(*goja.Object)
		b, bObject := right.(*goja.Object)
		if aObject && bObject && a != b {
			x, y := a.HostBindingValue(), b.HostBindingValue()
			if x != nil && y != nil && x.StrictEquals(y) {
				ctx.err = fmt.Errorf("independent Java strings have indistinguishable reference identities")
				panic(vm.NewTypeError(ctx.err.Error()))
			}
		}
		return vm.ToValue(left.StrictEquals(right))
	})
	_ = vm.Set(localReceiverBinding, func(call goja.FunctionCall) goja.Value {
		val := call.Argument(0)
		if obj, ok := val.(*goja.Object); ok && obj == vm.GlobalObject() {
			ctx.err = fmt.Errorf("a global JavaScript receiver is unsupported")
			panic(vm.NewTypeError(ctx.err.Error()))
		}
		return val
	})
	// The Function constructor carries no Ranger-validated direct eval site.
	// The native direct eval instruction uses the host guard and resolver below.
	blockDynamic := vm.ToValue(func(call goja.FunctionCall) goja.Value {
		ctx.err = fmt.Errorf("dynamically compiled policy code is unsupported")
		panic(vm.NewTypeError(ctx.err.Error()))
	})
	ctor := vm.Get("Function").ToObject(vm)
	ctx.functionConstructor = ctor
	proto := ctor.Get("prototype").ToObject(vm)
	_ = proto.DefineDataProperty("constructor", blockDynamic, goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
	_ = blockDynamic.ToObject(vm).DefineDataProperty("prototype", proto, goja.FLAG_FALSE, goja.FLAG_FALSE, goja.FLAG_FALSE)
	vm.SetParserOptions(parser.WithDisableSourceMaps)
	state := &scriptRuntime{vm: vm, ctx: ctx, needsJSON: needsJSON}
	state.installEvalResolver()
	vm.SetEvalGuard(func(source goja.String, direct bool, body *ast.Program) error {
		if !direct || body == nil || body.File == nil || !source.StrictEquals(vm.ToValue(body.File.Source())) {
			ctx.err = fmt.Errorf("dynamically compiled policy code is unsupported")
			return ctx.err
		}
		return nil
	})
	_ = vm.Set("Function", blockDynamic)
	users := request.UserStore
	mixedNullGroup := request.NullUserGroup && len(request.UserGroups) > 0
	badUsers := users != nil && (users.UserAttrMapping == nil || (len(request.UserGroups) > 0 || request.NullUserGroup) && users.GroupAttrMapping == nil)
	var nullMappingMessage string
	var errorConstructor goja.Value
	if mixedNullGroup {
		nullMappingMessage = nullGroupSortMessage(request.UserGroups, request.NullGroupAt)
		if needsJSON {
			return nil, errors.New(nullMappingMessage)
		}
	} else if badUsers {
		if needsJSON {
			return nil, errors.New("RangerUserStore has a null attribute mapping required by the script")
		}
		mapping := "userAttrMapping"
		if users.UserAttrMapping != nil {
			mapping = "groupAttrMapping"
		}
		nullMappingMessage = fmt.Sprintf("java.lang.NullPointerException: Cannot invoke \"java.util.Map.get(Object)\" because %q is null", mapping)
	}
	if nullMappingMessage != "" {
		errorConstructor = vm.Get("Error")
	}
	initAttributes := func() {
		if nullMappingMessage != "" {
			// The lazy Java call fails inside ScriptEngine.eval(). Rhino lets
			// the script catch it; otherwise Ranger uses ctx.result (or false).
			// Eager JSON initialization above fails outside that catch.
			exception, _ := vm.New(errorConstructor, vm.ToValue(nullMappingMessage))
			_ = exception.Set("name", "JavaException")
			panic(exception)
		}
	}
	inRole := func(role goja.Value) bool {
		initAttributes()
		return !goja.IsNull(role) && !goja.IsUndefined(role) && slices.Contains(request.UserRoles, scriptText(role))
	}
	inGroup := func(group goja.Value) bool {
		initAttributes()
		if goja.IsNull(group) || goja.IsUndefined(group) {
			return request.NullUserGroup
		}
		return slices.Contains(request.UserGroups, scriptText(group))
	}
	ctx.methods = map[string]goja.Value{
		"isInRole": vm.ToValue(inRole), "isInGroup": vm.ToValue(inGroup),
		"getUser":   vm.ToValue(func() goja.Value { return vmText(vm, request.User) }),
		"getResult": vm.ToValue(func() bool { return ctx.result }),
		"setResult": vm.ToValue(func(call goja.FunctionCall) goja.Value { ctx.setResult(call.Argument(0)); return goja.Undefined() }),
	}
	bindTagMethods(ctx, request)
	globals, err := userAttributeBindings(ctx, request, needsJSON, initAttributes)
	if err != nil {
		return nil, err
	}
	if needsJSON && request.NullUserGroup {
		// Jackson could not serialize the null group name as a map key. The
		// partial Java prelude left the remaining JSON variables undefined.
		state.needsJSON = false
	}
	globals["ctx"] = vm.NewDynamicObject(ctx)
	for name, value := range globals {
		if err := vm.Set(name, value); err != nil {
			return nil, err
		}
	}
	state.objectPrototype = vm.Get("Object").ToObject(vm).Get("prototype").ToObject(vm)
	return state, nil
}

func (state *scriptRuntime) ensureIntrinsics() {
	if !state.intrinsicsInstalled {
		state.ctx.installIntrinsicGuards()
		state.intrinsicsInstalled = true
	}
}

func (state *scriptRuntime) run(program *compiledScript) (goja.Value, bool, error) {
	vm, ctx := state.vm, state.ctx
	if program.code == nil {
		// Rhino caught a parse error before any statements or setters ran.
		return goja.Null(), ctx.result, nil
	}
	if len(program.runtimeSites) > 0 {
		if ctx.runtimeSites == nil {
			ctx.runtimeSites = make(map[*ast.Program]scriptcheck.RuntimeSite)
		}
		maps.Copy(ctx.runtimeSites, program.runtimeSites)
	}
	if ctx.activeProgram != nil && ctx.activeProgram != program {
		ctx.multiplePrograms = true
	}
	ctx.activeProgram = program
	if program.inspectIntrinsics {
		state.ensureIntrinsics()
	}
	timer := time.AfterFunc(time.Second, func() { vm.Interrupt("policy script exceeded execution time") })
	defer timer.Stop()
	value, err := vm.RunProgram(program.code)
	if ctx.err != nil {
		return nil, false, ctx.err
	}
	if err != nil {
		// RangerRequestScriptEvaluator.evaluateScriptImpl catches ScriptException.
		// Distinguish a missing external binding from a portable script exception.
		if exc, ok := err.(*goja.Exception); ok {
			if obj, ok := exc.Value().(*goja.Object); ok {
				name := obj.Get("name")
				if name != nil && name.String() == "ReferenceError" {
					message := obj.Get("message").String()
					if state.needsJSON || !missingJSONBinding(message) {
						return nil, false, fmt.Errorf("evaluate Ranger script: %w", err)
					}
				}
			}
			return goja.Null(), ctx.result, nil
		}
		return nil, false, fmt.Errorf("evaluate Ranger script: %w", err)
	}
	return unwrapScriptString(value), ctx.result, nil
}

func missingJSONBinding(message string) bool {
	name, ok := strings.CutSuffix(message, " is not defined")
	switch name {
	case "_ctx", "REQ", "RES", "TAG", "TAGNAMES", "TAGS", "UGA", "UG", "UGNAMES", "URNAMES", "USER", "J":
		return ok
	}
	return false
}
