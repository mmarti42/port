package policyevaluator

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/validityschedule"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

const conditionPackage = "org.apache.ranger.plugin.conditionevaluator."
const hiveTogether = conditionPackage + "RangerHiveResourcesAccessedTogetherCondition"
const hiveApart = conditionPackage + "RangerHiveResourcesNotAccessedTogetherCondition"

// IsStandardCondition identifies the non-script evaluators implemented by the
// engine. RangerSimpleMatcher is the release's context-matcher test extension.
func IsStandardCondition(class string) bool {
	if class == hiveTogether || class == hiveApart {
		return true
	}
	name, ok := strings.CutPrefix(class, conditionPackage)
	if !ok {
		return false
	}
	switch name {
	case "RangerSimpleMatcher", "RangerIpMatcher", "RangerTimeOfDayMatcher", "RangerActionMatcher",
		"RangerContextAttributeValueInCondition", "RangerContextAttributeValueNotInCondition",
		"RangerAccessedFromClusterCondition", "RangerAccessedNotFromClusterCondition",
		"RangerAccessedFromClusterTypeCondition", "RangerAccessedNotFromClusterTypeCondition",
		"RangerAnyOfExpectedTagsPresentConditionEvaluator", "RangerNoneOfExpectedTagsPresentConditionEvaluator",
		"RangerTagsAllPresentConditionEvaluator", "RangerValidityScheduleConditionEvaluator":
		return true
	}
	return false
}

func compileStandardCondition(def model.ConditionDef, values []string) (conditionMatcher, error) {
	// Both release classes only build resource matchers for a Hive service
	// definition. isMatched() returns its initial true on Greenplum and tag.
	if def.Evaluator == hiveTogether || def.Evaluator == hiveApart {
		return func(model.AccessRequest) (bool, error) { return true, nil }, nil
	}
	values = slices.Clone(values)
	name := strings.TrimPrefix(def.Evaluator, conditionPackage)
	switch name {
	case "RangerSimpleMatcher":
		key := def.EvaluatorOptions["CONTEXT_NAME"]
		var patterns []*regexp.Regexp
		for _, v := range values {
			re, err := wildcardRegex(v, false)
			if err != nil {
				return nil, err
			}
			patterns = append(patterns, re)
		}
		return func(r model.AccessRequest) (bool, error) {
			if key == "" || len(patterns) == 0 {
				return true, nil
			}
			v := r.Context[key]
			if v == nil {
				return false, nil
			}
			text, ok := v.(string)
			if !ok {
				return false, fmt.Errorf("RangerSimpleMatcher context %s is not a string", key)
			}
			return !model.JavaBlank(text) && slices.ContainsFunc(patterns, func(re *regexp.Regexp) bool { return re.MatchString(text) }), nil
		}, nil
	case "RangerIpMatcher":
		return ipMatcher(values), nil
	case "RangerActionMatcher":
		return actionMatcher(values), nil
	case "RangerTimeOfDayMatcher":
		return timeOfDayMatcher(values), nil
	case "RangerValidityScheduleConditionEvaluator":
		var schedules []*validityschedule.Evaluator
		for _, v := range values {
			if !json.Valid([]byte(v)) || strings.TrimSpace(v) == "null" {
				continue
			}
			e, errs := validityschedule.Compile(json.RawMessage(v), time.Local, time.Time{})
			if len(errs) == 0 {
				schedules = append(schedules, e)
			}
		}
		return func(r model.AccessRequest) (bool, error) {
			return len(schedules) == 0 || r.AccessTime == nil || slices.ContainsFunc(schedules, func(e *validityschedule.Evaluator) bool { return e.Applicable(r.AccessTime.Time) }), nil
		}, nil
	case "RangerContextAttributeValueInCondition", "RangerContextAttributeValueNotInCondition":
		key, configured := def.EvaluatorOptions["attributeName"]
		negative := name == "RangerContextAttributeValueNotInCondition"
		return func(r model.AccessRequest) (bool, error) {
			v := r.Context[key]
			if !configured || len(values) == 0 || v == nil {
				return true, nil
			}
			text, ok := v.(string)
			return (ok && slices.Contains(values, text)) != negative, nil
		}, nil
	case "RangerAccessedFromClusterCondition", "RangerAccessedNotFromClusterCondition", "RangerAccessedFromClusterTypeCondition", "RangerAccessedNotFromClusterTypeCondition":
		negative := strings.Contains(name, "NotFrom")
		useType := strings.Contains(name, "ClusterType")
		return func(r model.AccessRequest) (bool, error) {
			value, specified := r.ClusterName, r.ClusterNameSpecified
			if useType {
				value, specified = r.ClusterType, r.ClusterTypeSpecified
			}
			if len(values) == 0 {
				return true, nil
			}
			present := (specified || value != "") && slices.Contains(values, value)
			return present != negative, nil
		}, nil
	default:
		return tagCondition(name, values), nil
	}
}

func tagCondition(name string, values []string) conditionMatcher {
	for i := range values {
		values[i] = model.JavaTrim(values[i])
	}
	return func(r model.AccessRequest) (bool, error) {
		has := func(v string) bool {
			return slices.ContainsFunc(r.Tags, func(t model.TagForEval) bool { return t.Type == v })
		}
		if name == "RangerTagsAllPresentConditionEvaluator" {
			return !slices.ContainsFunc(values, func(v string) bool { return !has(v) }), nil
		}
		return slices.ContainsFunc(values, has) != (name == "RangerNoneOfExpectedTagsPresentConditionEvaluator"), nil
	}
}

var allIPWildcards = regexp.MustCompile("^([*]([.][*])*|[*](:[*])*)$")
var trailingIPv4 = regexp.MustCompile("([.][*])+$")
var trailingIPv6 = regexp.MustCompile("(:[*])+$")

func ipMatcher(values []string) conditionMatcher {
	exact := map[string]bool{}
	var prefixes []string
	allowAny := len(values) == 0
	for _, v := range values {
		digest := v
		switch {
		case allIPWildcards.MatchString(v):
			digest = ""
		case strings.Contains(v, "."):
			digest = trailingIPv4.ReplaceAllString(v, ".")
		default:
			digest = strings.ToLower(trailingIPv6.ReplaceAllString(v, ":"))
		}
		switch {
		case digest == "":
			allowAny = true
		case digest == v:
			exact[v] = true
		default:
			prefixes = append(prefixes, digest)
		}
	}
	return func(r model.AccessRequest) (bool, error) {
		if allowAny || !r.HasClientIP() {
			return true, nil
		}
		ip := r.ClientIPAddress
		lower := strings.ToLower(ip)
		dotted := strings.Contains(ip, ".")
		return dotted && exact[ip] || !dotted && exact[lower] || slices.ContainsFunc(prefixes, func(p string) bool { return dotted && strings.HasPrefix(ip, p) || strings.HasPrefix(lower, p) }), nil
	}
}

func actionMatcher(values []string) conditionMatcher {
	exact := map[string]bool{}
	var prefixes []string
	anyAction := false
	for _, v := range values {
		action := cases.Lower(language.Und).String(model.JavaTrim(v))
		if action == "" {
			continue
		}
		if prefix, ok := strings.CutSuffix(action, "*"); ok {
			prefix = model.JavaTrim(prefix)
			if prefix == "" {
				anyAction = true
			}
			prefixes = append(prefixes, prefix)
		} else {
			exact[action] = true
		}
	}
	anyAction = anyAction || len(prefixes)+len(exact) == 0
	return func(r model.AccessRequest) (bool, error) {
		if anyAction || model.JavaBlank(r.Action) {
			return anyAction, nil
		}
		action := cases.Lower(language.Und).String(r.Action)
		return exact[action] || slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(action, p) }), nil
	}
}

var timeOfDayRange = regexp.MustCompile("(?i)^ *([0-9]{1,2})(?::([0-9]{1,2}))? *([ap])[.]?m[.]? *- *([0-9]{1,2})(?::([0-9]{1,2}))? *([ap])[.]?m[.]? *$")

func timeOfDayMatcher(values []string) conditionMatcher {
	var ranges [][2]int
	minutes := func(hr, min, marker string) int {
		h, _ := strconv.Atoi(hr)
		m, _ := strconv.Atoi(min)
		if h == 12 {
			h = 0
		}
		if strings.EqualFold(marker, "p") {
			h += 12
		}
		return h*60 + m
	}
	for _, v := range values {
		if m := timeOfDayRange.FindStringSubmatch(v); m != nil {
			ranges = append(ranges, [2]int{minutes(m[1], m[2], m[3]), minutes(m[4], m[5], m[6])})
		}
	}
	return func(r model.AccessRequest) (bool, error) {
		if r.AccessTime == nil || len(ranges) == 0 {
			return true, nil
		}
		at := r.AccessTime.In(time.Local)
		now := at.Hour()*60 + at.Minute()
		for _, span := range ranges {
			if span[0] < span[1] && span[0] <= now && now <= span[1] || span[0] >= span[1] && (now >= span[0] || now <= span[1]) {
				return true, nil
			}
		}
		return false, nil
	}
}
