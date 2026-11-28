// Package policystore publishes full Greenplum ACCESS snapshots to concurrent
// readers. Every evaluation uses policies and role membership from one install.
package policystore

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/snapshot"
)

var ErrNotReady = errors.New("no policy snapshot installed")

type Store struct {
	service string
	writer  sync.Mutex
	active  atomic.Pointer[generation]
}

type generation struct {
	engine        *policyengine.RangerPolicyEngine
	policyVersion *int64
	roles         *model.RoleIndex
	roleVersion   *int64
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
	s.writer.Lock()
	defer s.writer.Unlock()

	doc, err := snapshot.Parse(policiesJSON)
	if err != nil {
		return err
	}
	if err := s.validateSnapshot(doc); err != nil {
		return err
	}
	next := &generation{policyVersion: doc.PolicyVersion}
	previous := s.active.Load()
	if previous != nil {
		if err := checkVersion("policy", doc.PolicyVersion, previous.policyVersion); err != nil {
			return err
		}
		next.roles, next.roleVersion = previous.roles, previous.roleVersion
	}
	if rolesJSON != nil {
		roles, err := model.ParseRangerRoles(rolesJSON)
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
	policies := make([]model.Policy, 0, len(doc.Policies))
	for _, policy := range doc.Policies {
		if policy.IsEnabled != nil && !*policy.IsEnabled {
			continue
		}
		if err := s.validatePolicy(policy, next.roles != nil); err != nil {
			return fmt.Errorf("policy %d (%s): %w", policy.ID, policy.Name, err)
		}
		policies = append(policies, policy.Policy)
	}
	// AbstractServiceStore uses this capability when preparing the service
	// definition. The actual tag-policy repository is validated separately.
	delete(doc.ServiceDef.Options, "enableTagBasedPolicies")
	next.engine, err = policyengine.New(doc.ServiceDef.ServiceDef, policies, nil, nil)
	if err != nil {
		return err
	}
	s.active.Store(next)
	return nil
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
	case doc.TagPolicies != nil:
		return errors.New("tagPolicies require a tag policy engine")
	case len(doc.SecurityZones) != 0:
		return errors.New("securityZones require zone-aware policy selection")
	case doc.AuditMode != nil && *doc.AuditMode != snapshot.AuditDefault:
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
		case "policy.download.auth.users", "ranger.plugins.conf.mapping.regex.separator":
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

func (s *Store) validatePolicy(p snapshot.Policy, haveRoles bool) error {
	if p.Service != nil && *p.Service != s.service {
		return fmt.Errorf("policy service %q does not match %q", *p.Service, s.service)
	}
	if p.ServiceType != nil && *p.ServiceType != "greenplum" {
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
	if err := validateConditions(p.Conditions, haveRoles); err != nil {
		return err
	}
	for _, items := range [][]model.PolicyItem{p.PolicyItems, p.DenyPolicyItems, p.AllowExceptions, p.DenyExceptions} {
		for _, item := range items {
			if len(item.Roles) != 0 && !haveRoles {
				return errors.New("a role snapshot is required for role membership")
			}
			if err := validateConditions(item.Conditions, haveRoles); err != nil {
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
	return state.engine.Evaluate(req)
}
