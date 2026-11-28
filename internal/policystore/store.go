// Package policystore publishes full Greenplum ACCESS snapshots to concurrent
// readers. Every evaluation uses policies and role membership from one install.
package policystore

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmarti42/port/internal/auditfilter"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/snapshot"
	"github.com/mmarti42/port/internal/tagenricher"
)

var ErrNotReady = errors.New("no policy snapshot installed")

type Store struct {
	service string
	writer  sync.Mutex
	active  atomic.Pointer[generation]
}

type generation struct {
	engine          *policyengine.RangerPolicyEngine
	policyVersion   *int64
	roles           *model.RoleIndex
	roleVersion     *int64
	policySource    *snapshot.ServicePolicies
	tagSource       *model.ServiceTags
	enricher        *tagenricher.Enricher
	audit, tagAudit auditfilter.Filters
}

func New(serviceName string) (*Store, error) {
	if strings.TrimSpace(serviceName) == "" {
		return nil, errors.New("expected a Greenplum service name")
	}
	return &Store{service: serviceName}, nil
}

// Install publishes both documents after successful validation and compilation.
// Nil rolesJSON retains the installed role index. On first load, a policy that
// uses roles requires an explicit roles snapshot, which may contain zero roles.
func (s *Store) Install(policiesJSON, rolesJSON []byte) error {
	return s.InstallDocuments(Documents{Policies: policiesJSON, Roles: rolesJSON})
}

// Documents carries full downloads. Nil retains an installed component after a 304.
type Documents struct {
	Policies, Roles, Tags []byte
}

func (s *Store) InstallDocuments(input Documents) error {
	s.writer.Lock()
	defer s.writer.Unlock()

	next := &generation{}
	previous := s.active.Load()
	if previous != nil {
		next.roles, next.roleVersion = previous.roles, previous.roleVersion
		next.tagSource = previous.tagSource
	}
	var err error
	var doc *snapshot.ServicePolicies
	if input.Policies != nil {
		doc, err = snapshot.Parse(input.Policies)
		if err != nil {
			return err
		}
	} else if previous != nil {
		doc = previous.policySource
	} else {
		return ErrNotReady
	}
	if err := s.validateSnapshot(doc); err != nil {
		return err
	}
	next.policySource, next.policyVersion = doc, doc.PolicyVersion
	if previous != nil {
		if err := checkVersion("policy", doc.PolicyVersion, previous.policyVersion); err != nil {
			return err
		}
	}
	if input.Roles != nil {
		roles, err := model.ParseRangerRoles(input.Roles)
		if err != nil {
			return err
		}
		if roles.ServiceName != s.service {
			return fmt.Errorf("roles serviceName %q does not match %q", roles.ServiceName, s.service)
		}
		if err := checkVersion("role", roles.RoleVersion, next.roleVersion); err != nil {
			return err
		}
		next.roles, next.roleVersion = model.NewRoleIndex(roles), roles.RoleVersion
	}
	if input.Tags != nil {
		tags, err := model.ParseServiceTags(input.Tags)
		if err != nil {
			return err
		}
		if tags.IsDelta {
			return errors.New("tag delta requires a full ServiceTags document")
		}
		if tags.ServiceName != s.service {
			return fmt.Errorf("tags serviceName %q does not match %q", tags.ServiceName, s.service)
		}
		if next.tagSource != nil {
			if err := checkVersion("tag", tags.TagVersion, next.tagSource.TagVersion); err != nil {
				return err
			}
		}
		next.tagSource = tags
	}
	policies := make([]model.Policy, 0, len(doc.Policies))
	for _, policy := range doc.Policies {
		if policy.IsEnabled != nil && !*policy.IsEnabled {
			continue
		}
		if err := validatePolicy(policy, next.roles != nil, s.service, doc.ServiceDef.ServiceDef); err != nil {
			return fmt.Errorf("policy %d (%s): %w", policy.ID, policy.Name, err)
		}
		policies = append(policies, policy.Policy)
	}
	// AbstractServiceStore uses this capability when preparing the service
	// definition. The actual tag-policy repository is validated separately.
	def := doc.ServiceDef.ServiceDef
	def.Options = maps.Clone(def.Options)
	delete(def.Options, "enableTagBasedPolicies")
	// An inline ServiceTags document is the offline counterpart of the tag
	// retriever. Other enrichers must still be handled by their own implementation.
	def.ContextEnrichers, err = consumeTagEnricher(def.ContextEnrichers)
	if err != nil {
		return err
	}
	next.audit, err = auditfilter.Compile(def, doc.ServiceConfig)
	if err != nil {
		return err
	}
	if next.tagSource != nil {
		next.enricher, err = tagenricher.New(def, next.tagSource)
		if err != nil {
			return err
		}
	}
	if tagRepo := doc.TagPolicies; tagRepo != nil {
		if tagRepo.ServiceDef.Name != "tag" {
			return fmt.Errorf("tagPolicies has unsupported service type %q", tagRepo.ServiceDef.Name)
		}
		if err := validateServiceConfig(tagRepo.ServiceConfig); err != nil {
			return err
		}
		next.tagAudit, err = auditfilter.Compile(tagRepo.ServiceDef.ServiceDef, tagRepo.ServiceConfig)
		if err != nil {
			return err
		}
		var tagPolicies []model.Policy
		for _, policy := range tagRepo.Policies {
			if policy.IsEnabled != nil && !*policy.IsEnabled {
				continue
			}
			relevant, keep := policyengine.NormalizeTagPolicy(policy.Policy, def.Name)
			if !keep {
				continue
			}
			selected := policy
			selected.Policy = relevant
			if err := validatePolicy(selected, next.roles != nil, tagRepo.ServiceName, tagRepo.ServiceDef.ServiceDef); err != nil {
				return fmt.Errorf("tag policy %d (%s): %w", policy.ID, policy.Name, err)
			}
			tagPolicies = append(tagPolicies, policy.Policy)
		}
		if next.tagSource == nil && (len(tagPolicies) > 0 || next.tagAudit.HasFilters()) {
			return errors.New("a full ServiceTags snapshot is required for tagPolicies on initial load")
		}
		next.engine, err = policyengine.NewWithTags(def, policies, nil, nil, tagRepo.ServiceDef.ServiceDef, tagPolicies)
	} else {
		next.engine, err = policyengine.New(def, policies, nil, nil)
	}
	if err != nil {
		return err
	}
	s.active.Store(next)
	return nil
}

func consumeTagEnricher(definitions []json.RawMessage) ([]json.RawMessage, error) {
	var remaining []json.RawMessage
	for _, raw := range definitions {
		var def struct{ Enricher string }
		if err := json.Unmarshal(raw, &def); err != nil {
			return nil, err
		}
		if def.Enricher != "org.apache.ranger.plugin.contextenricher.RangerTagEnricher" {
			remaining = append(remaining, raw)
		}
	}
	return remaining, nil
}

func checkVersion(component string, candidate, current *int64) error {
	if current == nil {
		return nil
	}
	if candidate == nil {
		return fmt.Errorf("missing %s version after installed version %d", component, *current)
	}
	if *candidate < *current {
		return fmt.Errorf("%s version %d precedes installed version %d", component, *candidate, *current)
	}
	return nil
}

func (s *Store) validateSnapshot(doc *snapshot.ServicePolicies) error {
	switch {
	case doc.ServiceName != s.service:
		return fmt.Errorf("snapshot serviceName %q does not match %q", doc.ServiceName, s.service)
	case doc.ServiceDef.Name != "greenplum":
		return fmt.Errorf("expected Greenplum service type, received %q", doc.ServiceDef.Name)
	case len(doc.SecurityZones) != 0:
		return errors.New("securityZones require zone-aware policy selection")
	case doc.AuditMode != nil && *doc.AuditMode != snapshot.AuditDefault && *doc.AuditMode != "audit-all" && *doc.AuditMode != "audit-none":
		return fmt.Errorf("unsupported auditMode %q", *doc.AuditMode)
	}
	return validateServiceConfig(doc.ServiceConfig)
}

// ServiceREST uses download.auth.users on the server. RangerAuthContext
// forwards the other keys below to the request processor. With case conversion
// disabled and no replacement patterns, the standard RegEx mapper is identity.
func validateServiceConfig(config map[string]*string) error {
	for key, value := range config {
		switch key {
		case "policy.download.auth.users", "ranger.plugins.conf.mapping.regex.separator", auditfilter.ConfigKey:
			continue
		case "ranger.plugins.conf.ldap.username.caseconversion", "ranger.plugins.conf.ldap.groupname.caseconversion":
			if value == nil || *value == "none" {
				continue
			}
		case "ranger.plugins.conf.mapping.username.handler", "ranger.plugins.conf.mapping.groupname.handler":
			if value == nil || *value == "org.apache.ranger.ugsyncutil.transform.RegEx" {
				continue
			}
		}
		return fmt.Errorf("unsupported serviceConfig setting %q", key)
	}
	return nil
}

func validatePolicy(p snapshot.Policy, haveRoles bool, service string, def model.ServiceDef) error {
	if p.Service != nil && *p.Service != service {
		return fmt.Errorf("policy service %q does not match %q", *p.Service, service)
	}
	if p.ServiceType != nil && *p.ServiceType != def.Name {
		return fmt.Errorf("unsupported policy serviceType %q", *p.ServiceType)
	}
	var extra struct {
		Options              map[string]json.RawMessage `json:"options"`
		DataMaskPolicyItems  []json.RawMessage          `json:"dataMaskPolicyItems"`
		RowFilterPolicyItems []json.RawMessage          `json:"rowFilterPolicyItems"`
	}
	if err := json.Unmarshal(p.OriginalJSON(), &extra); err != nil {
		return err
	}
	if len(extra.Options) != 0 || len(extra.DataMaskPolicyItems) != 0 || len(extra.RowFilterPolicyItems) != 0 {
		return errors.New("policy options, data masks, and row filters are unsupported")
	}
	for _, fields := range append([]map[string]model.PolicyResource{p.Resources}, p.AdditionalResources...) {
		for key, resource := range fields {
			if resource.IsRecursive {
				return fmt.Errorf("recursive resource %q is unsupported", key)
			}
		}
	}
	if err := validateConditions(p.Conditions, haveRoles, def); err != nil {
		return err
	}
	for _, items := range [][]model.PolicyItem{p.PolicyItems, p.DenyPolicyItems, p.AllowExceptions, p.DenyExceptions} {
		for _, item := range items {
			if len(item.Roles) != 0 && !haveRoles {
				return errors.New("a role snapshot is required for role membership")
			}
			if err := validateConditions(item.Conditions, haveRoles, def); err != nil {
				return err
			}
		}
	}
	return nil
}

// Evaluate derives roles from the installed snapshot and uses groups supplied
// by the trusted Greenplum caller. An error never carries a permitted result.
func (s *Store) Evaluate(req model.AccessRequest) (model.AccessResult, error) {
	state := s.active.Load()
	if state == nil {
		return model.AccessResult{}, ErrNotReady
	}
	if len(req.UserRoles) != 0 {
		return model.AccessResult{}, errors.New("userRoles are determined by the installed Ranger roles snapshot")
	}
	if state.roles != nil {
		req.UserRoles = state.roles.RolesForUserAndGroups(req.User, req.UserGroups)
	}
	if req.AccessTime == nil {
		req.AccessTime = &model.AccessTime{Time: time.Now()}
	}
	var tags []model.TagForEval
	var err error
	if state.enricher != nil {
		tags, err = state.enricher.Enrich(req)
		if err != nil {
			return model.AccessResult{}, err
		}
	}
	result, err := state.engine.EvaluateWithTags(req, tags)
	if err != nil {
		return model.AccessResult{}, err
	}
	if mode := state.policySource.AuditMode; mode != nil {
		switch *mode {
		case "audit-all":
			result.IsAudited = true
		case "audit-none":
			result.IsAudited = false
		}
	}
	override, err := state.tagAudit.Tags(req, result, tags)
	if err == nil && override == nil {
		override, err = state.audit.Resource(req, result)
	}
	if err != nil {
		return model.AccessResult{}, err
	}
	if override != nil {
		result.IsAudited = *override
	}
	return result, nil
}
