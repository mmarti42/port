package policystore

import (
	"fmt"
	"strings"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
	"github.com/mmarti42/port/internal/scriptcheck"
)

// validateConditions checks every branch before publication. Testing for an
// unimplemented JavaScript global with typeof can otherwise silently grant.
func validateConditions(conditions []model.Condition, haveRoles bool, def model.ServiceDef) error {
	if def.DisableCustomConditions {
		return nil
	}
nextCondition:
	for _, condition := range conditions {
		var definition model.ConditionDef
		for _, decl := range def.PolicyConditions {
			if decl.Name == condition.Type {
				if policyevaluator.IsStandardCondition(decl.Evaluator) {
					continue nextCondition
				}
				definition = decl
				break
			}
		}
		source, _ := policyevaluator.ConditionScript(definition, condition.Values)
		if model.JavaBlank(source) {
			continue
		}
		if err := validateProgram(source, haveRoles, true); err != nil {
			return fmt.Errorf("condition %q: %w", condition.Type, err)
		}
	}
	return nil
}

func validateRequestExpressions(value string, haveRoles bool) error {
	check := scriptcheck.New(haveRoles)
	for _, source := range policyevaluator.RequestExpressions(value) {
		if err := check.ValidateStatic("request-expression", policyevaluator.PrepareScript(source), false); err != nil {
			return fmt.Errorf("request expression %q: %w", source, err)
		}
	}
	return nil
}

func validateProgram(source string, haveRoles, condition bool) error {
	return scriptcheck.New(haveRoles).ValidateStatic("policy", policyevaluator.PrepareScript(source), condition)
}

func validateResourceExpressions(resources map[string]model.PolicyResource, def model.ServiceDef, haveRoles bool) error {
	for _, field := range def.Resources {
		raw, ok := field.MatcherOptions["replaceReqExpressions"]
		if ok && !strings.EqualFold(raw, "true") {
			continue
		}
		for _, v := range resources[field.Name].Values {
			if err := validateRequestExpressions(v, haveRoles); err != nil {
				return fmt.Errorf("resource %q: %w", field.Name, err)
			}
		}
	}
	return nil
}
