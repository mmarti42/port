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
	program *goja.Program
	invert  bool
}
type conditions []scriptCondition

func compileConditions(raw []model.Condition, s *ServiceSchema) (conditions, error) {
	var result conditions
	for _, c := range raw {
		def, ok := s.conditions[c.Type]
		if !ok {
			return nil, fmt.Errorf("undeclared script condition %q", c.Type)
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
		program, err := goja.Compile(c.Type, source, false)
		if err != nil {
			return nil, fmt.Errorf("compile %s: %w", c.Type, err)
		}
		result = append(result, scriptCondition{program, reverse})
	}
	return result, nil
}

func (c conditions) match(r model.AccessRequest) (bool, error) {
	for _, script := range c {
		matched, err := runScript(script.program, r)
		if err != nil || matched == script.invert {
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

func runScript(program *goja.Program, request model.AccessRequest) (bool, error) {
	vm := goja.New()
	result := false
	inRole := func(role string) bool { return slices.Contains(request.UserRoles, role) }
	inGroup := func(group string) bool { return slices.Contains(request.UserGroups, group) }
	ctx := &scriptContext{vm: vm, methods: map[string]goja.Value{
		"isInRole":  vm.ToValue(inRole),
		"isInGroup": vm.ToValue(inGroup),
		"getUser":   vm.ToValue(func() string { return request.User }),
		"getResult": vm.ToValue(func() bool { return result }),
		"setResult": vm.ToValue(func(value bool) { result = value }),
	}}
	bindTagMethods(ctx, request)
	for name, value := range map[string]any{"ctx": vm.NewDynamicObject(ctx), "IS_IN_ROLE": inRole, "IS_IN_GROUP": inGroup} {
		if err := vm.Set(name, value); err != nil {
			return false, err
		}
	}
	timer := time.AfterFunc(time.Second, func() { vm.Interrupt("policy script exceeded execution time") })
	defer timer.Stop()
	value, err := vm.RunProgram(program)
	if ctx.err != nil {
		return false, ctx.err
	}
	if err != nil {
		return false, fmt.Errorf("evaluate Ranger script: %w", err)
	}
	if value != nil && value.ExportType() == reflect.TypeFor[bool]() {
		return value.ToBoolean(), nil
	}
	return result, nil
}
