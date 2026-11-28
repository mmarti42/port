// Package auditfilter implements RangerAuditPolicyEvaluator for resource and tag filters.
package auditfilter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/mmarti42/port/internal/jtext"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
)

const ConfigKey = "ranger.plugin.audit.filters"

type filter struct {
	AccessResult string                          `json:"accessResult"`
	Resources    map[string]model.PolicyResource `json:"resources"`
	AccessTypes  []string                        `json:"accessTypes"`
	Actions      []string                        `json:"actions"`
	Users        jtext.Names                     `json:"users"`
	Groups       jtext.Names                     `json:"groups"`
	Roles        jtext.Names                     `json:"roles"`
	IsAudited    *bool                           `json:"isAudited"`
	matcher      *policyevaluator.RangerDefaultPolicyEvaluator
}

type Filters struct{ rules []filter }

func (f Filters) HasFilters() bool { return len(f.rules) != 0 }

// ValidateResources lets the snapshot installer apply its script checks to the
// same decoded resources used by each audit rule.
func (f Filters) ValidateResources(check func(map[string]model.PolicyResource) error) error {
	for i, rule := range f.rules {
		if err := check(rule.Resources); err != nil {
			return fmt.Errorf("%s[%d]: %w", ConfigKey, i, err)
		}
	}
	return nil
}

func Compile(def model.ServiceDef, config map[string]*string) (Filters, error) {
	var ret Filters
	value := config[ConfigKey]
	if value == nil || strings.TrimSpace(*value) == "" {
		return ret, nil
	}
	if err := json.Unmarshal(allowSingleQuotes(*value), &ret.rules); err != nil {
		return Filters{}, fmt.Errorf("%s: %w", ConfigKey, err)
	}
	var schema *policyevaluator.ServiceSchema
	for i := range ret.rules {
		rule := &ret.rules[i]
		switch rule.AccessResult {
		case "", "DENIED", "ALLOWED", "NOT_DETERMINED":
		default:
			return Filters{}, fmt.Errorf("%s[%d]: unknown accessResult %q", ConfigKey, i, rule.AccessResult)
		}
		if len(rule.Resources) != 0 {
			if schema == nil {
				var err error
				schema, err = policyevaluator.NewServiceSchema(model.ServiceDef{Resources: def.Resources})
				if err != nil {
					return Filters{}, err
				}
			}
			var err error
			rule.matcher, err = policyevaluator.Compile(model.Policy{Resources: rule.Resources}, schema)
			if err != nil {
				return Filters{}, fmt.Errorf("%s[%d]: %w", ConfigKey, i, err)
			}
		}
	}
	return ret, nil
}

// Jackson enables ALLOW_SINGLE_QUOTES for this service configuration value.
// Convert string delimiters without changing apostrophes in double-quoted
// strings, escaped quotes, or embedded JSON punctuation.
func allowSingleQuotes(src string) []byte {
	var out bytes.Buffer
	var quote byte
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
			out.WriteByte('"')
		case quote != 0 && c == quote:
			quote = 0
			out.WriteByte('"')
		case quote != 0 && c == '\\' && i+1 < len(src):
			i++
			if !(quote == '\'' && src[i] == '\'') {
				out.WriteByte('\\')
			}
			out.WriteByte(src[i])
		case quote == '\'' && c == '"':
			out.WriteString(`\"`)
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

func (f filter) matchesItem(r model.AccessRequest, result model.AccessResult) bool {
	switch f.AccessResult {
	case "DENIED":
		if !result.IsAccessDetermined || result.IsAllowed {
			return false
		}
	case "ALLOWED":
		if !result.IsAccessDetermined || !result.IsAllowed {
			return false
		}
	case "NOT_DETERMINED":
		if result.IsAccessDetermined {
			return false
		}
	}
	if len(f.Actions)+len(f.AccessTypes) != 0 && !slices.Contains(f.Actions, r.Action) && !slices.Contains(f.AccessTypes, r.AccessType) {
		return false
	}
	if len(f.Users)+len(f.Groups)+len(f.Roles) == 0 || slices.Contains(f.Groups, "public") || slices.Contains(f.Users, "{USER}") || slices.Contains(f.Users, r.User) {
		return true
	}
	if slices.Contains(f.Users, "{OWNER}") && r.Resource.OwnerUser != nil && r.User == *r.Resource.OwnerUser {
		return true
	}
	for _, group := range r.UserGroups {
		if slices.Contains(f.Groups, group) {
			return true
		}
	}
	for _, role := range r.UserRoles {
		if slices.Contains(f.Roles, role) {
			return true
		}
	}
	return false
}

func (f filter) matchesResource(r model.AccessRequest) (bool, error) {
	if f.matcher == nil {
		return true, nil
	}
	match, err := f.matcher.Applies(r)
	return match != policyevaluator.None, err
}

// Resource and Tags return nil when Ranger would retain the previous audit decision.
func (f Filters) Resource(r model.AccessRequest, result model.AccessResult) (*bool, error) {
	for _, rule := range f.rules {
		if rule.IsAudited == nil || !rule.matchesItem(r, result) {
			continue
		}
		ok, err := rule.matchesResource(r)
		if err != nil {
			return nil, err
		}
		if ok {
			return rule.IsAudited, nil
		}
	}
	return nil, nil
}

func (f Filters) Tags(r model.AccessRequest, result model.AccessResult, tags []model.TagForEval) (*bool, error) {
	for _, rule := range f.rules {
		if rule.IsAudited == nil || !rule.matchesItem(r, result) {
			continue
		}
		for _, tag := range tags {
			if rule.matcher != nil && tag.MatchType == "DESCENDANT" && !(r.IsAny() || r.ResourceMatchingScope == "SELF_OR_DESCENDANTS") {
				continue
			}
			req := r
			req.Resource.Elements = map[string]string{"tag": tag.Type}
			ok, err := rule.matchesResource(req)
			if err != nil {
				return nil, err
			}
			if ok {
				return rule.IsAudited, nil
			}
		}
	}
	return nil, nil
}
