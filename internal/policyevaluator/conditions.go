package policyevaluator

import (
	"fmt"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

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
		// A caller compiling individual conditions must fail closed as well.
		return nil, ErrJavaScriptDisabled
	}
	return result, nil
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
