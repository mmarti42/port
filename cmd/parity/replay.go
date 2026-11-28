package main

import (
	"encoding/json"
	"strings"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/tagenricher"
	"github.com/mmarti42/port/internal/transformpolicy"
)

type replay func(scenario, int) (model.TransformResult, error)

func fixtureEvaluator(document []byte, input suite) (replay, error) {
	// Full Greenplum exports go through the same store as check-access. Small
	// unit-test fixtures without a service name use the direct engine API.
	if input.ServiceDef.Name == "greenplum" && input.ServiceName != "" {
		return greenplumEvaluator(document, input)
	}
	if input.inlineTagObjects {
		info := input.TagPolicyInfo
		access, err := policyengine.NewWithTags(input.ServiceDef, input.Policies, input.UserRoles, input.GroupRoles, info.ServiceDef, info.TagPolicies)
		if err != nil {
			return nil, err
		}
		return func(test scenario, kind int) (model.TransformResult, error) {
			var tags []model.TagForEval
			if raw, ok := test.Request.Context["TAGS"].(string); ok && raw != "" {
				if err := json.Unmarshal([]byte(raw), &tags); err != nil {
					return model.TransformResult{}, err
				}
			}
			result, err := access.EvaluateWithTags(test.Request, tags)
			return model.TransformResult{AccessResult: result}, err
		}, nil
	}
	if input.apacheForwarding || len(input.ServiceConfig) > 0 || input.TagPolicyInfo != nil && (input.ServiceDef.Name == "hive" || len(input.TagPolicyInfo.ServiceDef.ContextEnrichers) > 0) {
		return apacheConfiguredEvaluator(document, input)
	}
	var access *policyengine.RangerPolicyEngine
	var transforms *transformpolicy.Engine
	var err error
	for _, test := range input.Tests {
		if test.Result != nil && access == nil {
			if info := input.TagPolicyInfo; info != nil {
				access, err = policyengine.NewWithTags(input.ServiceDef, input.Policies, input.UserRoles, input.GroupRoles, info.ServiceDef, info.TagPolicies)
			} else {
				access, err = policyengine.New(input.ServiceDef, input.Policies, input.UserRoles, input.GroupRoles)
			}
			if err != nil {
				return nil, err
			}
		}
		if (test.DataMaskResult != nil || test.RowFilterResult != nil) && transforms == nil {
			transforms, err = transformpolicy.New(input.ServiceDef, input.Policies, input.UserRoles, input.GroupRoles)
			if err != nil {
				return nil, err
			}
		}
	}
	return func(test scenario, kind int) (model.TransformResult, error) {
		req := test.Request
		// Gson maps unknown enum constants to null in Apache TestPolicyEngine.
		// SELF_OR_CHILD is a per-element scope, not a ResourceMatchingScope.
		if req.ResourceMatchingScope == "SELF_OR_CHILD" {
			req.ResourceMatchingScope = ""
		}
		if len(test.UserAttributes) > 0 || len(test.GroupAttributes) > 0 {
			req.UserStore = &model.RangerUserStore{UserAttrMapping: test.UserAttributes, GroupAttrMapping: test.GroupAttributes}
		}
		if kind != 0 {
			return transforms.Evaluate(req, kind)
		}
		var tags []model.TagForEval
		if source, ok := req.Context["TAGS"].(string); ok {
			// Tests with manually supplied timed tags feed the original tag
			// objects (including their options) to Ranger. Use the production
			// tag enricher to apply schedules in the case's time zone.
			doc, err := fixtureTagDocument(input.ServiceName, req, source)
			if err != nil {
				return model.TransformResult{}, err
			}
			def := input.ServiceDef
			def.Resources = []model.ResourceDef{{Name: "path"}}
			enricher, err := tagenricher.New(def, &doc)
			if err != nil {
				return model.TransformResult{}, err
			}
			tags, err = enricher.Enrich(req)
			if err != nil {
				return model.TransformResult{}, err
			}
		}
		result, err := access.EvaluateWithTags(req, tags)
		return model.TransformResult{AccessResult: result}, err
	}, nil
}

func greenplumEvaluator(document []byte, input suite) (replay, error) {
	newStore := func(tags json.RawMessage) (*policystore.Store, error) {
		store, err := policystore.New(input.ServiceName)
		if err != nil {
			return nil, err
		}
		err = store.InstallDocuments(policystore.Documents{Policies: document, Tags: tags, Roles: input.Roles})
		return store, err
	}
	store, err := newStore(input.ServiceTags)
	if err != nil {
		return nil, err
	}
	var withoutTags *policystore.Store
	for _, test := range input.Tests {
		if test.EmptyServiceTags {
			empty, err := json.Marshal(struct {
				Service string `json:"serviceName"`
			}{input.ServiceName})
			if err != nil {
				return nil, err
			}
			withoutTags, err = newStore(empty)
			if err != nil {
				return nil, err
			}
			break
		}
	}
	return func(test scenario, kind int) (model.TransformResult, error) {
		current := store
		if test.EmptyServiceTags {
			current = withoutTags
		}
		if kind != 0 {
			return current.EvaluateTransform(test.Request, kind)
		}
		result, err := current.Evaluate(test.Request)
		return model.TransformResult{AccessResult: result}, err
	}, nil
}

func maskEnabled(result model.TransformResult) bool {
	return result.MaskType != nil && *result.MaskType != "" && !strings.EqualFold(*result.MaskType, "MASK_NONE")
}
