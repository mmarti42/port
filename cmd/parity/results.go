package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/mmarti42/port/internal/model"
)

type observation struct {
	model.TransformResult
	info                       map[string]*string
	maskEnabled, filterEnabled bool
	productDenial              *model.AccessResult
}

func (o *observation) readTransform(row oracleRow) error {
	if row.Kind != model.DataMask && row.Kind != model.RowFilter {
		return fmt.Errorf("unknown policyType %d", row.Kind)
	}
	if row.MaskEnabled == nil || row.FilterEnabled == nil {
		return fmt.Errorf("missing transform enabled flags")
	}
	o.maskEnabled, o.filterEnabled = *row.MaskEnabled, *row.FilterEnabled
	for _, field := range []struct {
		name string
		raw  json.RawMessage
		out  any
	}{
		{"maskType", row.MaskType, &o.MaskType}, {"maskCondition", row.MaskCondition, &o.MaskCondition},
		{"maskValue", row.MaskValue, &o.MaskValue}, {"filterExpr", row.FilterExpr, &o.FilterExpr},
		{"additionalInfo", row.AdditionalInfo, &o.info},
	} {
		if len(field.raw) == 0 {
			return fmt.Errorf("missing Java %s", field.name)
		}
		if err := json.Unmarshal(field.raw, field.out); err != nil {
			return fmt.Errorf("%s: %w", field.name, err)
		}
	}
	return nil
}

func compareResult(w io.Writer, k key, wanted expected, ref observation, got model.TransformResult) (int, error) {
	n := 0
	if wanted.Allowed != nil {
		n += checkField(w, k, "fixture/Java allowed", *wanted.Allowed, ref.IsAllowed)
	}
	if wanted.Audited != nil {
		n += checkField(w, k, "fixture/Java audited", *wanted.Audited, ref.IsAudited)
	}
	if wanted.Determined != nil {
		n += checkField(w, k, "fixture/Java determined", *wanted.Determined, ref.IsAccessDetermined)
	}
	// Some Apache ACCESS fixtures contain stale policy IDs, including two
	// contradictory IDs for identical CA requests. Their JUnit asserts
	// allowed/audited only. Always compare the real Java ID with Go below.
	compareFixtureID := true
	if k.Kind == 0 {
		switch k.Suite {
		case "test_policyengine_policylevel_conditions.json", "test_policyengine_audit_filter_hive.json", "test_policyengine_resource_hierarchy_tags.json", "test_policyengine_hive_default_policies.json", "test_policyengine_hive.json":
			compareFixtureID = false
		case "test_policyengine_marker_access_types.json":
			// Case 41 specifies policy 3. The original JUnit asserts only
			// the booleans here; the observed Java and Go decisions use 9.
			compareFixtureID = k.Index != 41
		case "test_policyengine_hdfs_multiple_accesses.json":
			// Case 0 specifies policy 6; the grouped request returns 5.
			compareFixtureID = k.Index != 0
		case "test_policyengine_audit_filter_hdfs.json":
			compareFixtureID = k.Index != 0 && k.Index != 1 && k.Index != 11
		case "test_policyengine_tag_hive.json":
			compareFixtureID = k.Index != 0 && k.Index != 11 && k.Index != 13
		case "test_policyengine_hbase_multiple_matching_policies.json":
			compareFixtureID = k.Index != 0 && k.Index != 3
		case "test_policyengine_hdfs.json":
			compareFixtureID = k.Index != 1
		}
	}
	if wanted.PolicyID != nil && compareFixtureID {
		n += checkField(w, k, "fixture/Java policyId", *wanted.PolicyID, ref.PolicyID)
	}
	if wanted.PolicyVersion != nil {
		var version *int64
		if err := json.Unmarshal(wanted.PolicyVersion, &version); err != nil {
			return n, fmt.Errorf("%v expected policyVersion: %w", k, err)
		}
		n += checkField(w, k, "fixture/Java policyVersion", nullable(version), nullable(ref.PolicyVersion))
	}
	for name, v := range wanted.AdditionalInfo {
		actual, ok := transformField(ref.TransformResult, name)
		if !ok {
			return n, fmt.Errorf("%v: unknown fixture additionalInfo key %q", k, name)
		}
		n += checkField(w, k, "fixture/Java additionalInfo."+name, nullable(v), nullable(actual))
	}
	// Stock fixture assertions above always use the original Java observation.
	// A named script-policy case has an independently specified native denial
	// and emits no SQL obligations.
	if ref.productDenial != nil {
		ref = observation{TransformResult: model.TransformResult{AccessResult: *ref.productDenial}}
	}
	n += checkField(w, k, "determined", ref.IsAccessDetermined, got.IsAccessDetermined)
	n += checkField(w, k, "allowed", ref.IsAllowed, got.IsAllowed)
	n += checkField(w, k, "audited", ref.IsAudited, got.IsAudited)
	if got.Reason != ref.Reason {
		fmt.Fprintf(w, "%s / case %d kind %d (%s): expected reason %q, got %q (policy %d version %v audited %t)\n",
			k.Suite, k.Index, k.Kind, k.Name, ref.Reason, got.Reason, got.PolicyID, nullable(got.PolicyVersion), got.IsAudited)
		n++
	}
	n += checkField(w, k, "policyId", ref.PolicyID, got.PolicyID)
	n += checkField(w, k, "policyVersion", nullable(ref.PolicyVersion), nullable(got.PolicyVersion))
	if k.Kind == 0 {
		return n, nil
	}
	// Apache's fixture calls the optional value "maskValue" in some null
	// examples, while the Java additionalInfo map uses "maskedValue".
	for key, v := range ref.info {
		actual, ok := transformField(got, key)
		if !ok {
			return n, fmt.Errorf("%v: unmapped Java additionalInfo key %q", k, key)
		}
		n += checkField(w, k, "additionalInfo."+key, nullable(v), nullable(actual))
	}
	n += checkField(w, k, "maskType", nullable(ref.MaskType), nullable(got.MaskType))
	n += checkField(w, k, "maskCondition", nullable(ref.MaskCondition), nullable(got.MaskCondition))
	n += checkField(w, k, "maskValue", nullable(ref.MaskValue), nullable(got.MaskValue))
	n += checkField(w, k, "filterExpr", nullable(ref.FilterExpr), nullable(got.FilterExpr))
	n += checkField(w, k, "maskEnabled", ref.maskEnabled, maskEnabled(got))
	n += checkField(w, k, "rowFilterEnabled", ref.filterEnabled, got.FilterExpr != nil && *got.FilterExpr != "")
	return n, nil
}

func transformField(result model.TransformResult, name string) (*string, bool) {
	switch name {
	case "maskType":
		return result.MaskType, true
	case "maskCondition":
		return result.MaskCondition, true
	case "maskedValue", "maskValue":
		return result.MaskValue, true
	case "filterExpr":
		return result.FilterExpr, true
	default:
		return nil, false
	}
}
