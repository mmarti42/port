package policyevaluator

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

// RangerScriptConditionEvaluator uses the first condition value as a JavaScript
// program. Compilation is reusable, while request state belongs to one runtime.
type scriptCondition struct {
	program   *goja.Program
	needsJSON bool
	invert    bool
}
type conditionMatcher func(model.AccessRequest) (bool, error)
type conditions []conditionMatcher

func compileConditions(raw []model.Condition, s *ServiceSchema) (conditions, error) {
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
		if len(c.Values) == 0 || strings.TrimSpace(c.Values[0]) == "" {
			continue
		}
		source := c.Values[0]
		reverse := false
		if def.Evaluator == templateEvaluator {
			reverse = strings.EqualFold(source, "no") || strings.EqualFold(source, "false")
			source = def.EvaluatorOptions["scriptTemplate"]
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
func compileScript(name, source string) (*goja.Program, error) {
	source = PrepareScript(source)
	if strings.Contains(source, ".intersects(") {
		source = `Object.defineProperty(Array.prototype, 'intersects', {
		  value: function(other) {
		    return other != null && this.some(function(value) { return other.indexOf(value) !== -1; });
		  }
		});` + source
	}
	return goja.Compile(name, source, false)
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
	methods map[string]goja.Value
	vm      *goja.Runtime
	err     error
}

func (c *scriptContext) Get(key string) goja.Value {
	if f, ok := c.methods[key]; ok {
		return f
	}
	c.err = fmt.Errorf("unsupported Ranger script binding ctx.%s", key)
	panic(c.vm.NewTypeError(c.err.Error()))
}

func (c *scriptContext) Set(key string, val goja.Value) bool { return false }
func (c *scriptContext) Has(key string) bool                 { _, ok := c.methods[key]; return ok }
func (c *scriptContext) Delete(key string) bool              { return false }
func (c *scriptContext) Keys() []string                      { return slices.Sorted(maps.Keys(c.methods)) }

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

func runProgram(program *goja.Program, request model.AccessRequest, needsJSON bool) (goja.Value, bool, error) {
	vm := goja.New()
	result := false
	ctx := &scriptContext{vm: vm}
	users := request.UserStore
	badUsers := users != nil && (users.UserAttrMapping == nil || len(request.UserGroups) > 0 && users.GroupAttrMapping == nil)
	if badUsers && needsJSON {
		return nil, false, fmt.Errorf("RangerUserStore has a null attribute mapping required by the script")
	}
	initAttributes := func() {
		if badUsers {
			ctx.err = fmt.Errorf("RangerUserStore has a null attribute mapping required by the script")
			panic(vm.NewTypeError(ctx.err.Error()))
		}
	}
	inRole := func(role string) bool { initAttributes(); return slices.Contains(request.UserRoles, role) }
	inGroup := func(group string) bool { initAttributes(); return slices.Contains(request.UserGroups, group) }
	ctx.methods = map[string]goja.Value{
		"isInRole": vm.ToValue(inRole), "isInGroup": vm.ToValue(inGroup),
		"getUser":   vm.ToValue(func() string { return request.User }),
		"getResult": vm.ToValue(func() bool { return result }),
		"setResult": vm.ToValue(func(value bool) { result = value }),
	}
	bindTagMethods(ctx, request)
	globals, err := userAttributeBindings(ctx, request, needsJSON, initAttributes)
	if err != nil {
		return nil, false, err
	}
	globals["ctx"] = vm.NewDynamicObject(ctx)
	for name, value := range globals {
		if err := vm.Set(name, value); err != nil {
			return nil, false, err
		}
	}
	timer := time.AfterFunc(time.Second, func() { vm.Interrupt("policy script exceeded execution time") })
	defer timer.Stop()
	value, err := vm.RunProgram(program)
	if ctx.err != nil {
		return nil, false, ctx.err
	}
	if err != nil {
		return nil, false, fmt.Errorf("evaluate Ranger script: %w", err)
	}
	return value, result, nil
}
