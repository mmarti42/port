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
	"github.com/dop251/goja/parser"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/rhino"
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
		program, err := compileScopedScript(c.Type, source, true, s.rhinoLocale)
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
	locale            rhino.MessageLocale
	code              *goja.Program
	closedFunctions   []compiledClosedFunction
	inspectIntrinsics bool
	evalDisabled      bool
}

func compileScript(name, source string) (*compiledScript, error) {
	return compileScopedScript(name, source, true, rhino.English)
}

func compileScopedScript(name, source string, condition bool, locale rhino.MessageLocale) (*compiledScript, error) {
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
	p, disabled, err := parsePolicyScript(name, source)
	if disabled {
		return &compiledScript{evalDisabled: true}, nil
	}
	if err != nil || strings.Contains(source, "...") {
		var syntax *scriptcheck.Checker
		p, err = syntax.ParseStatic(name, source)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return &compiledScript{}, nil
		}
	}
	closed, err := compileClosedFunctions(p, condition, locale)
	if err != nil {
		return nil, err
	}
	code, err := compileRangerAST(p, condition)
	if errors.Is(err, scriptcheck.ErrGroupConstLoop) {
		return &compiledScript{}, nil
	}
	if err != nil {
		return nil, err
	}
	return &compiledScript{locale: locale, code: code, closedFunctions: closed, inspectIntrinsics: mayInspectIntrinsics(source)}, nil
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
	locale                                                        rhino.MessageLocale
	functionConstructor                                           *goja.Object
	methods                                                       map[string]goja.Value
	wrapped                                                       map[string]goja.Value
	groupHostMembers                                              map[string]goja.Value
	groupFunctionPrototype, groupFunctionCall, groupFunctionApply *goja.Object
	groupValueOf                                                  goja.Value
	vm                                                            *goja.Runtime
	err                                                           error
	result                                                        bool
	userIdentity, actionIdentity                                  model.JavaStringIdentity
	contextStringOrigins                                          *model.ContextStringOrigins
}

func (c *scriptContext) Get(key string) goja.Value {
	if key == "result" {
		return c.vm.ToValue(c.result)
	}
	if getter := scriptcheck.ContextBeanGetter(key); getter != "" {
		call, _ := goja.AssertFunction(c.Get(getter))
		value, err := call(goja.Undefined())
		if err != nil {
			panic(err)
		}
		return value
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
				if key == "getRequestContextAttribute" && c.contextStringOrigins != nil {
					obj, boxed := v.(*goja.Object)
					name, literal := args.Argument(0).(goja.String)
					if boxed && literal && obj.HostBindingReference() == nil {
						if id := c.contextStringOrigins.Attributes[name.String()]; id.Known() {
							obj.SetHostBindingReference(id)
						}
					}
				}
				return v
			}
			switch key {
			case "getUser", "getAction", "getClientType", "getClientIPAddress", "getSessionId", "getRequestData", "getCurrentTagType", "getResource":
				if stable == nil {
					id := model.JavaStringIdentity{}
					if key == "getUser" {
						id = c.userIdentity
					} else if key == "getAction" {
						id = c.actionIdentity
					} else if c.contextStringOrigins != nil {
						switch key {
						case "getClientType":
							id = c.contextStringOrigins.ClientType
						case "getRequestData":
							id = c.contextStringOrigins.RequestData
						}
					}
					stable = c.scriptStringWithIdentity(scriptText(v), id)
				}
				return stable
			}
			return scriptString(c.vm, scriptText(v))
		}).ToObject(c.vm).MarkRhinoHost()
		if scriptcheck.EnumeratedCtxMethod(key) {
			fn.SetRhinoValueEnumerator(nil, nil)
		}
		c.wrapped[key] = fn
		return fn
	}
	if scriptcheck.IsAbsentCtxMember(key) {
		return nil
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
func (c *scriptContext) Has(key string) bool {
	_, ok := c.methods[key]
	return ok || key == "result" || scriptcheck.ContextBeanGetter(key) != ""
}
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
	closedFunctions     []compiledClosedFunction
	ctx                 *scriptContext
	needsJSON           bool
	objectPrototype     *goja.Object
	intrinsicsInstalled bool
	evalDisabled        bool
}

func runProgram(program *compiledScript, request model.AccessRequest, needsJSON bool) (goja.Value, bool, error) {
	if program.evalDisabled {
		return nil, false, ErrEvalDisabled
	}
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
	ctx := &scriptContext{vm: vm, wrapped: map[string]goja.Value{}, userIdentity: request.UserStringIdentity, actionIdentity: request.ActionStringIdentity, contextStringOrigins: request.ContextStringOrigins}
	fnPrototype := vm.Get("Function").ToObject(vm).Get("prototype").ToObject(vm)
	ctx.groupFunctionPrototype = fnPrototype
	ctx.groupFunctionCall, ctx.groupFunctionApply = fnPrototype.Get("call").ToObject(vm), fnPrototype.Get("apply").ToObject(vm)
	ctx.groupValueOf = vm.Get("Object").ToObject(vm).Get("prototype").ToObject(vm).Get("valueOf")
	_ = vm.Set(groupMemberBinding, func(call goja.FunctionCall) goja.Value {
		method := call.Argument(0)
		for _, name := range []string{"size", "isEmpty", "contains", "toString"} {
			if known := ctx.groupHostMembers[name]; known != nil && known == method {
				return known
			}
		}
		ctx.err = fmt.Errorf("unsupported function receiver for the Ranger group set")
		panic(vm.NewTypeError("%s", ctx.err))
	})
	vm.EnableRhinoGroupKeys()
	enableStringEnumeration(ctx)
	vm.EnableRhinoIteration(func() {
		ctx.err = fmt.Errorf("for each enumeration of a Java host object is unsupported")
		panic(vm.NewTypeError("%s", ctx.err))
	})
	_ = vm.Set(hostIdentityBinding, func(call goja.FunctionCall) goja.Value {
		left, right := call.Argument(0), call.Argument(1)
		a, aObject := left.(*goja.Object)
		b, bObject := right.(*goja.Object)
		if aObject && bObject && a != b {
			x, y := a.HostBindingValue(), b.HostBindingValue()
			if x != nil && y != nil && x.StrictEquals(y) {
				leftRef, _ := a.HostBindingReference().(model.JavaStringIdentity)
				rightRef, _ := b.HostBindingReference().(model.JavaStringIdentity)
				if same, known := leftRef.Same(rightRef); known {
					return vm.ToValue(same)
				}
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
	// Policy scripts cannot compile new code using the Function constructor.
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
	if err := state.disableEval(); err != nil {
		return nil, err
	}
	_ = vm.Set("Function", blockDynamic)
	state.bindClosedConstructor(blockDynamic)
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
	bindScriptLogging(ctx)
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
	hostContext := vm.NewDynamicObject(ctx).MarkRhinoHost()
	if err := hostContext.SetPrototype(nil); err != nil {
		return nil, err
	}
	vm.SetRhinoContextObject(hostContext)
	globals["ctx"] = hostContext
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
	ctx.locale = program.locale
	if program.evalDisabled || state.evalDisabled {
		return nil, false, ErrEvalDisabled
	}
	if program.code == nil {
		// Rhino caught a parse error before any statements or setters ran.
		return goja.Null(), ctx.result, nil
	}
	if program.inspectIntrinsics {
		state.ensureIntrinsics()
	}
	timer := time.AfterFunc(time.Second, func() { vm.Interrupt("policy script exceeded execution time") })
	defer timer.Stop()
	state.closedFunctions = program.closedFunctions
	defer func() { state.closedFunctions = nil }()
	value, err := vm.RunProgram(program.code)
	if state.evalDisabled {
		return nil, false, ErrEvalDisabled
	}
	if ctx.err != nil {
		return nil, false, ctx.err
	}
	if err != nil {
		// Ranger catches script exceptions and preserves the explicit result.
		// A missing external binding still diagnoses an incomplete native host.
		if exc, ok := err.(*goja.Exception); ok {
			if name := exc.UnresolvedBinding(); name != "" && !scriptcheck.IsAbsentGlobal(name) &&
				(state.needsJSON || !jsonBinding(name)) {
				return nil, false, fmt.Errorf("evaluate Ranger script: %w", err)
			}
			return goja.Null(), ctx.result, nil
		}
		return nil, false, fmt.Errorf("evaluate Ranger script: %w", err)
	}
	return unwrapScriptString(value), ctx.result, nil
}

func jsonBinding(name string) bool {
	switch name {
	case "_ctx", "REQ", "RES", "TAG", "TAGNAMES", "TAGS", "UGA", "UG", "UGNAMES", "URNAMES", "USER", "J":
		return true
	}
	return false
}
