// Package policystore publishes full Greenplum ACCESS snapshots to concurrent
// readers. Every evaluation uses policies and role membership from one install.
package policystore

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmarti42/port/internal/audit"
	"github.com/mmarti42/port/internal/auditfilter"
	"github.com/mmarti42/port/internal/geolocation"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
	"github.com/mmarti42/port/internal/requestprocessor"
	"github.com/mmarti42/port/internal/rhino"
	"github.com/mmarti42/port/internal/snapshot"
	"github.com/mmarti42/port/internal/tagenricher"
	"github.com/mmarti42/port/internal/transformpolicy"
)

var ErrNotReady = errors.New("no policy snapshot installed")

type Store struct {
	rhinoLocale rhino.MessageLocale
	service     string
	options     Options
	writer      sync.Mutex
	active      atomic.Pointer[generation]
}

type generation struct {
	processor               *requestprocessor.Processor
	resourceTemplates       map[string][]string
	rawTags                 []byte
	tagsFromAdmin           bool
	fileTags                map[string]json.RawMessage
	usesAdminTags           bool
	suppressImplicitTags    bool
	addedUserEnricher       bool
	localTagVersion         *int64
	superPrincipals         model.SuperPrincipals
	cached                  cachedDocuments
	options                 Options
	zones                   *zoneRepositories
	policyVersion           *int64
	roles                   *model.RoleIndex
	roleVersion             *int64
	policySource            *snapshot.ServicePolicies
	tagSource               *model.ServiceTags
	userSource              *model.RangerUserStore
	userStoreDigest         [sha256.Size]byte
	adminUserSource         *model.RangerUserStore
	adminUserRaw            json.RawMessage
	userStoreFromAdmin      bool
	manualUserStore         bool
	usesAdminUserStore      bool
	multiUserStores         map[string]json.RawMessage
	multiUserSources        map[string]*model.RangerUserStore
	multiCacheOrder         map[string]bool
	normalizationCacheOrder *bool
	normalizationRaw        json.RawMessage
	normalizationKey        string
	rolesSource             *model.RangerRoles
	enricher                *tagenricher.Enricher
	geolocation             *geolocation.Providers
	audit, tagAudit         auditfilter.Filters
	auditExclusions         audit.Exclusions
	opaqueAdminReferences   bool
}

func New(serviceName string) (*Store, error) {
	return NewWithOptions(serviceName, Options{})
}

// Options correspond to local Ranger plugin configuration, including request
// preprocessing, trusted identities, audit and cache behavior.
type Options struct {
	RhinoLocale                                                       string
	DisableCustomConditions                                           bool
	DisableTagPolicyEvaluation                                        bool
	DisableContextEnrichers                                           bool
	EnableImplicitUserStoreEnricher                                   bool
	DisableTagRetriever                                               bool
	DisableUserStoreRetriever                                         bool
	UserStoreFromAdmin                                                bool
	DisableUserStoreStringDedup                                       bool
	NameTransformation, ConvertEmailToUsername, UseForwardedIPAddress bool
	TrustedProxyAddresses                                             []string
	ClusterName, ClusterType                                          string
	FallbackSupported                                                 bool
	DefaultServiceForType                                             bool
	ResolveACLRoles                                                   bool
	SuperUsers, SuperGroups                                           []string
	Audit                                                             audit.Sink
	AuditAppType                                                      string
	AuditExcludeUsers, AuditExcludeGroups, AuditExcludeRoles          []string
	UseRangerGroups, UseOnlyRangerGroups                              bool
	CacheFile                                                         string
	TagResourceDir                                                    string
}

func NewWithOptions(serviceName string, options Options) (*Store, error) {
	if strings.TrimSpace(serviceName) == "" {
		return nil, errors.New("expected a Greenplum service name")
	}
	options.AuditExcludeUsers = slices.Clone(options.AuditExcludeUsers)
	options.TrustedProxyAddresses = slices.Clone(options.TrustedProxyAddresses)
	options.SuperUsers = slices.Clone(options.SuperUsers)
	options.SuperGroups = slices.Clone(options.SuperGroups)
	options.AuditExcludeGroups = slices.Clone(options.AuditExcludeGroups)
	options.AuditExcludeRoles = slices.Clone(options.AuditExcludeRoles)
	locale, err := rhino.ParseMessageLocale(options.RhinoLocale)
	if err != nil {
		return nil, err
	}
	return &Store{service: serviceName, options: options, rhinoLocale: locale}, nil
}

// Install publishes both documents after successful validation and compilation.
// Nil rolesJSON retains the installed role index. Before the first roles
// download Ranger evaluates policies with an empty set of memberships.
func (s *Store) Install(policiesJSON, rolesJSON []byte) error {
	return s.InstallDocuments(Documents{Policies: policiesJSON, Roles: rolesJSON})
}

// Documents carries full downloads. Nil retains an installed component after a 304.
type Documents struct {
	Policies, Roles, Tags, UserStore []byte
	MultiUserStores                  map[string]json.RawMessage
	retrievedUsers                   map[string]retrievedPublication
	retainedUsers                    map[string]bool
	MaterializedUserStore            bool
	opaqueAdminCache                 bool
}

// EmbeddedResourcePolicySource returns no update for a null optional document.
func (d *Documents) normalizeOptionalUpdates() {
	for _, packet := range []*[]byte{&d.Roles, &d.Tags, &d.UserStore} {
		if bytes.Equal(bytes.TrimSpace(*packet), []byte("null")) {
			*packet = nil
		}
	}
}

type installation struct {
	preparedUserEnricher         *bool
	fromAdmin                    bool
	delta                        bool
	policyChanges                *snapshot.PolicyChanges
	restoring                    bool
	savedTagFiles                map[string]json.RawMessage
	savedUserStoreOrigin         string
	publishedUserStores          bool
	savedMultiCacheOrder         map[string]bool
	savedNormalizationCacheOrder *bool
	savedUserStoreDigest         []byte
	savedNormalizationRaw        json.RawMessage
	savedNormalizationKey        string
	savedOpaqueAdminReferences   bool
}

func (s *Store) InstallDocuments(input Documents) error {
	s.writer.Lock()
	defer s.writer.Unlock()
	return s.installLocked(input, installation{})
}

// InstallLocalIfCurrent publishes files and external user sources read for a
// particular view. A concurrent policy replacement wins over the stale read.
func (s *Store) InstallLocalIfCurrent(base View, input Documents) error {
	s.writer.Lock()
	defer s.writer.Unlock()
	if base.state != s.active.Load() {
		return ErrGenerationChanged
	}
	return s.installLocked(input, installation{})
}

var ErrGenerationChanged = errors.New("policy store changed during Ranger Admin download")

// InstallUpdate ensures conditional Downloads referring to an old generation
// cannot overwrite a concurrent install. Deltas are expanded before publication.
func (s *Store) InstallUpdate(base View, input Documents) error {
	s.writer.Lock()
	defer s.writer.Unlock()
	if base.state != s.active.Load() {
		return ErrGenerationChanged
	}
	if input.Tags != nil {
		var header struct{ IsDelta bool }
		if err := json.Unmarshal(input.Tags, &header); err != nil {
			return err
		}
		if header.IsDelta {
			if base.state == nil {
				return ErrNotReady
			}
			full, err := snapshot.ApplyTagDelta(base.state.rawTags, input.Tags)
			if err != nil {
				return err
			}
			input.Tags = full
		}
	}
	addedUsers, err := s.prepareUserEnricher(&input, base.state)
	if err != nil {
		return err
	}
	err = s.installLocked(input, installation{fromAdmin: true, preparedUserEnricher: &addedUsers})
	if !errors.Is(err, snapshot.ErrPolicyDeltas) {
		return err
	}
	if base.state == nil {
		return ErrNotReady
	}
	var changes *snapshot.PolicyChanges
	input.Policies, changes, err = snapshot.ApplyPolicyDeltaWithChanges(base.state.policySource, input.Policies)
	if err != nil {
		return err
	}
	return s.installLocked(input, installation{fromAdmin: true, delta: true, policyChanges: changes, preparedUserEnricher: &addedUsers})
}

func (s *Store) installLocked(input Documents, install installation) error {
	input.normalizeOptionalUpdates()
	next := &generation{options: s.options}
	previous := s.active.Load()
	if install.preparedUserEnricher != nil {
		next.addedUserEnricher = *install.preparedUserEnricher
	} else {
		added, err := s.prepareUserEnricher(&input, previous)
		if err != nil {
			return err
		}
		next.addedUserEnricher = added
	}
	if previous != nil {
		next.roles, next.roleVersion = previous.roles, previous.roleVersion
		next.rolesSource = previous.rolesSource
		next.tagSource = previous.tagSource
		next.rawTags = previous.rawTags
		next.tagsFromAdmin = previous.tagsFromAdmin
		next.userSource = previous.userSource
		next.userStoreDigest = previous.userStoreDigest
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
	incomingDef := doc.ServiceDef.ServiceDef
	cacheDocument := *doc
	next.suppressImplicitTags = s.options.DisableTagPolicyEvaluation
	var previousZones *zoneRepositories
	if install.policyChanges != nil {
		if len(install.policyChanges.Resources) == 0 && len(install.policyChanges.Tags) == 0 && len(doc.SecurityZones) == 0 {
			return errors.New("empty Ranger policy delta without zones requires a full download")
		}
		previousZones = previous.zones
		// The delta clone of a RangerPolicyRepository keeps its definition.
		// The expanded wire document in input.Policies still has the new
		// header, exactly as ServicePolicies.applyDelta writes it to cache.
		doc.ServiceDef = previous.policySource.ServiceDef
		oldTags := previous.policySource.TagPolicies
		switch {
		case len(install.policyChanges.Tags) == 0 || doc.TagPolicies == nil:
			doc.TagPolicies = oldTags
			next.suppressImplicitTags = previous.suppressImplicitTags
		case oldTags != nil:
			tag := *doc.TagPolicies
			tag.ServiceDef = oldTags.ServiceDef
			doc.TagPolicies = &tag
		default:
			// The first clone with tag deltas creates a repository using only
			// CREATE entries. This constructor does not consult the full-load switch.
			tag := *doc.TagPolicies
			tag.Policies = install.policyChanges.CreatedTags
			doc.TagPolicies = &tag
		}
	} else if input.Policies == nil {
		next.suppressImplicitTags = previous.suppressImplicitTags
	} else if tag := doc.TagPolicies; tag != nil && (s.options.DisableTagPolicyEvaluation || tag.ServiceName == "" || tag.ServiceDef == nil) {
		next.suppressImplicitTags = true
		doc.TagPolicies = nil
	}
	if doc.TagPolicies != nil {
		next.suppressImplicitTags = false
	}
	if err := s.validateSnapshot(doc); err != nil {
		return err
	}
	next.policySource, next.policyVersion = doc, doc.PolicyVersion
	next.auditExclusions = audit.NewExclusions(doc.ServiceConfig, s.options.AuditExcludeUsers, s.options.AuditExcludeGroups, s.options.AuditExcludeRoles)
	next.superPrincipals = model.NewSuperPrincipals(doc.ServiceConfig, s.options.SuperUsers, s.options.SuperGroups)
	if previous != nil {
		if err := checkVersion("policy", doc.PolicyVersion, previous.policyVersion); err != nil {
			return err
		}
	}
	if input.Roles != nil {
		parse := model.ParseRangerRoles
		if install.fromAdmin && !install.restoring {
			parse = model.ParseAdminRoles
		}
		roles, err := parse(input.Roles)
		if err != nil {
			return err
		}
		if roles.ServiceName != "" && roles.ServiceName != s.service {
			return fmt.Errorf("roles serviceName %q does not match %q", roles.ServiceName, s.service)
		}
		if err := checkVersion("role", roles.RoleVersion, next.roleVersion); err != nil {
			return err
		}
		next.roles, next.roleVersion = model.NewRoleIndex(roles), roles.RoleVersion
		next.rolesSource = roles
	} else if next.roles == nil {
		next.roles = model.NewRoleIndex(nil)
	}
	if input.Tags != nil {
		tags, err := model.ParseServiceTags(input.Tags)
		if err != nil {
			return err
		}
		if tags.IsDelta {
			return errors.New("tag delta requires a full ServiceTags document")
		}
		if tags.ServiceName != "" && tags.ServiceName != s.service {
			return fmt.Errorf("tags serviceName %q does not match %q", tags.ServiceName, s.service)
		}
		if next.tagSource != nil && !(install.fromAdmin && previous != nil && !previous.usesAdminTags) {
			if err := checkVersion("tag", tags.TagVersion, next.tagSource.TagVersion); err != nil {
				return err
			}
		}
		next.tagSource = tags
		next.rawTags = bytes.Clone(input.Tags)
		next.tagsFromAdmin = install.fromAdmin
	}
	if err := next.installUserStores(doc, previous, input, install); err != nil {
		return err
	}
	// AbstractServiceStore uses this capability when preparing the service
	// definition. The actual tag-policy repository is validated separately.
	def, err := s.repositoryDefinition(doc.ServiceDef.ServiceDef)
	if err != nil {
		return err
	}
	def.DisableCustomConditions = s.options.DisableCustomConditions
	def.RhinoLocale = s.rhinoLocale
	compiledDoc := *doc
	if doc.TagPolicies != nil {
		tagRepo := *doc.TagPolicies
		tagDefinition := *tagRepo.ServiceDef
		tagDefinition.DisableCustomConditions = s.options.DisableCustomConditions
		tagDefinition.RhinoLocale = s.rhinoLocale
		tagDefinition.ContextEnrichers, err = consumeSnapshotEnrichers(tagDefinition.ContextEnrichers, s.options)
		if err != nil {
			return err
		}
		tagRepo.ServiceDef = &tagDefinition
		compiledDoc.TagPolicies = &tagRepo
	}
	next.audit, err = compileAuditFilters(def, doc.ServiceConfig, next.roles != nil)
	if err != nil {
		return err
	}
	if next.tagSource != nil && !(s.options.DisableTagRetriever && next.tagsFromAdmin) {
		next.enricher, err = tagenricher.NewWithStringDedup(def, next.tagSource, !s.options.DisableUserStoreStringDedup)
		if err != nil {
			return err
		}
	}
	if tagRepo := compiledDoc.TagPolicies; tagRepo != nil {
		if tagRepo.ServiceDef.Name != "tag" {
			return fmt.Errorf("tagPolicies has unsupported service type %q", tagRepo.ServiceDef.Name)
		}
		next.tagAudit, err = compileAuditFilters(tagRepo.ServiceDef.ServiceDef, tagRepo.ServiceConfig, next.roles != nil)
		if err != nil {
			return err
		}
	}
	if previous != nil && doc == previous.policySource {
		// Ranger delivers role, tag and user-store updates to the existing
		// policy engine. Keep its lazily initialized permission filters.
		next.zones = previous.zones
	} else {
		matcherDef := def
		if previousZones != nil {
			matcherDef, err = s.repositoryDefinition(incomingDef)
			if err != nil {
				return err
			}
		}
		next.zones, err = s.compileZoneRepositories(matcherDef, &compiledDoc, next.roles != nil, previousZones)
		if err != nil {
			return err
		}
		next.zones.acls, err = compileACLRepositories(&compiledDoc, next.zones)
		if err != nil {
			return err
		}
		next.zones.connectEvaluators(previousZones, install.policyChanges)
	}
	environment := requestprocessor.Environment{UserStore: next.userSource, Zones: next.zones.matcher}
	if next.roles != nil {
		environment.Roles = next.roles
	}
	files := install.savedTagFiles
	if previous != nil {
		files = previous.fileTags
	}
	environment.ContextEnrichers, err = compileContextEnrichers(doc, next, previous, tagFileLoad{saved: files, reload: input.Policies != nil && !install.delta, restoring: install.restoring})
	if err != nil {
		return err
	}
	next.processor, err = requestprocessor.New(requestprocessor.Options{
		NameTransformation: s.options.NameTransformation, ConvertEmailToUsername: s.options.ConvertEmailToUsername,
		UseRangerGroups: s.options.UseRangerGroups, UseOnlyRangerGroups: s.options.UseOnlyRangerGroups,
		UseForwardedIPAddress: s.options.UseForwardedIPAddress, TrustedProxyAddresses: s.options.TrustedProxyAddresses,
		ClusterName: s.options.ClusterName, ClusterType: s.options.ClusterType,
	}, doc.ServiceConfig, environment)
	if err != nil {
		return fmt.Errorf("serviceConfig request processor: %w", err)
	}
	next.resourceTemplates = resourceTemplatesAfterUpdate(def, previous)
	if s.options.CacheFile != "" {
		if previous != nil {
			next.cached = previous.cached
		}
		if install.policyChanges != nil {
			input.Policies, err = install.policyChanges.CacheDocument(&cacheDocument)
			if err != nil {
				return err
			}
		}
		if input.Policies != nil {
			input.Policies, err = snapshot.CacheMaskDefaults(input.Policies)
			if err != nil {
				return err
			}
		}
		next.cached.merge(input)
		next.cached.TagFiles, next.cached.TagsFromAdmin = next.fileTags, next.tagsFromAdmin
		if err := next.cacheUserStores(previous, install.restoring); err != nil {
			return err
		}
		if !install.restoring || next.cached.userStoresChanged(input, install) || !maps.EqualFunc(install.savedTagFiles, next.fileTags, func(a, b json.RawMessage) bool { return bytes.Equal(a, b) }) {
			if err := saveCache(s.options.CacheFile, s.service, next.cached); err != nil {
				return err
			}
		}
	}
	s.active.Store(next)
	return nil
}

func (s *Store) repositoryDefinition(def model.ServiceDef) (model.ServiceDef, error) {
	def.Options = maps.Clone(def.Options)
	delete(def.Options, "enableTagBasedPolicies")
	enrichers, err := consumeSnapshotEnrichers(def.ContextEnrichers, s.options)
	def.ContextEnrichers = enrichers
	return def, err
}

func compileAuditFilters(def model.ServiceDef, config map[string]*string, haveRoles bool) (auditfilter.Filters, error) {
	filters, err := auditfilter.Compile(def, config)
	if err == nil {
		err = filters.ValidateResources(func(resources map[string]model.PolicyResource) error {
			return validateResourceExpressions(resources, def, haveRoles)
		})
	}
	return filters, err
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
	}
	// ServicePolicies also contains Admin-side settings. Each runtime consumer
	// validates the properties it reads during generation construction.
	return nil
}

func validatePolicy(p snapshot.Policy, haveRoles bool, service string, def model.ServiceDef) error {
	if p.Service != nil && *p.Service != service {
		return fmt.Errorf("policy service %q does not match %q", *p.Service, service)
	}
	if p.ServiceType != nil && *p.ServiceType != def.Name {
		return fmt.Errorf("unsupported policy serviceType %q", *p.ServiceType)
	}
	// RangerPolicy.options is retained as JSON metadata. The release ACCESS,
	// DATAMASK and ROWFILTER evaluators do not read this map.
	if raw := p.Field("options"); raw != nil {
		var metadata map[string]json.RawMessage
		if err := json.Unmarshal(raw, &metadata); err != nil {
			return fmt.Errorf("policy options: %w", err)
		}
	}
	if p.PolicyType != model.DataMask && len(p.DataMaskPolicyItems) > 0 {
		return errors.New("data masks on a non-DATAMASK policy")
	}
	if p.PolicyType != model.RowFilter && len(p.RowFilterPolicyItems) > 0 {
		return errors.New("row filter items on a non-ROWFILTER policy")
	}
	if p.PolicyType < 0 || p.PolicyType > model.RowFilter {
		return fmt.Errorf("unknown policy type %d", p.PolicyType)
	}
	// Quarantined policies retain their structural scope in the compiled
	// evaluators. Their scripts must neither execute nor reject the snapshot.
	if policyevaluator.PolicyUsesDisabledEval(p.Policy, def) {
		return nil
	}
	resourceDef := transformpolicy.DefinitionForPolicyType(def, p.PolicyType)
	for _, fields := range append([]map[string]model.PolicyResource{p.Resources}, p.AdditionalResources...) {
		if err := validateResourceExpressions(fields, resourceDef, haveRoles); err != nil {
			return err
		}
	}
	if err := validateConditions(p.Conditions, haveRoles, def); err != nil {
		return err
	}
	itemsByKind := [][]model.PolicyItem{p.PolicyItems, p.DenyPolicyItems, p.AllowExceptions, p.DenyExceptions}
	for _, typed := range [][]model.TransformItem{p.DataMaskPolicyItems, p.RowFilterPolicyItems} {
		var items []model.PolicyItem
		for _, it := range typed {
			items = append(items, it.PolicyItem)
			var values []*string
			if info := it.DataMaskInfo; info != nil && p.PolicyType == model.DataMask {
				values = []*string{info.ValueExpr, info.ConditionExpr}
			}
			if info := it.RowFilterInfo; info != nil && p.PolicyType == model.RowFilter {
				values = []*string{info.FilterExpr}
			}
			for _, v := range values {
				if v != nil {
					expression := *v
					if p.PolicyType == model.RowFilter {
						expression = policyevaluator.ExpandRowFilter(expression)
					}
					if err := validateRequestExpressions(expression, haveRoles); err != nil {
						return err
					}
				}
			}
		}
		itemsByKind = append(itemsByKind, items)
	}
	for _, items := range itemsByKind {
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
	return s.View().Evaluate(req)
}

// View pins one installed generation for all access, masking and row-filter
// checks in a compound request, including checks on different subresources.
type View struct {
	implicitUserOptions       implicitUserOptions
	disableTagPolicies        bool
	disableContextEnrichers   bool
	disableTagRetriever       bool
	disableUserStoreRetriever bool
	defaultService            string
	auditGroup                *audit.Group
	skipAudit                 bool
	state                     *generation
	delegatedRoles            []string
}

// HasUserStoreDocument lets a file-backed refresh retain an unchanged user
// store from this specific published generation without recompiling policies.
func (v View) HasUserStoreDocument(raw []byte) bool {
	return v.state != nil && v.state.manualUserStore && v.state.adminUserSource != nil && sha256.Sum256(raw) == v.state.userStoreDigest
}

func (s *Store) View() View {
	v := View{
		implicitUserOptions:       s.options.implicitUserOptions(),
		state:                     s.active.Load(),
		disableTagPolicies:        s.options.DisableTagPolicyEvaluation,
		disableContextEnrichers:   s.options.DisableContextEnrichers,
		disableTagRetriever:       s.options.DisableTagRetriever,
		disableUserStoreRetriever: s.options.DisableUserStoreRetriever,
	}
	if s.options.DefaultServiceForType {
		v.defaultService = s.service
	}
	return v
}

// DefaultService is Ranger's optional service-name mapping for type greenplum.
func (v View) DefaultService() string { return v.defaultService }

// WithDelegatedRoles is used after the PDP REST layer has authenticated a
// principal allowed to supply another user's Ranger roles.
func (v View) WithDelegatedRoles(roles []string) View {
	v.delegatedRoles = slices.Clone(roles)
	return v
}

func (s *Store) Ready() bool { return s.active.Load() != nil }

// Uninstall handles ServiceNotFound from Ranger Admin. Existing pinned views
// finish their requests and subsequent requests receive ErrNotReady.
func (s *Store) Uninstall() error {
	s.writer.Lock()
	defer s.writer.Unlock()
	return s.uninstallLocked()
}

func (s *Store) UninstallIfCurrent(base View) error {
	s.writer.Lock()
	defer s.writer.Unlock()
	if base.state != s.active.Load() {
		return ErrGenerationChanged
	}
	return s.uninstallLocked()
}

func (s *Store) uninstallLocked() error {
	s.active.Store(nil)
	if s.options.CacheFile != "" {
		return saveCache(s.options.CacheFile, s.service, cachedDocuments{})
	}
	return nil
}

// Versions reports the installed component versions for conditional downloads.
// A missing version uses Ranger's initial value of -1.
type Versions struct{ Policies, Roles, Tags, UserStore int64 }

func (s *Store) Versions() Versions {
	return s.View().Versions()
}

func (view View) Versions() Versions {
	v := Versions{-1, -1, -1, -1}
	if g := view.state; g != nil {
		if g.policyVersion != nil {
			v.Policies = *g.policyVersion
		}
		if g.roleVersion != nil {
			v.Roles = *g.roleVersion
		}
		if !g.usesAdminTags {
			if g.localTagVersion != nil {
				v.Tags = *g.localTagVersion
			}
		} else if g.tagSource != nil && g.tagSource.TagVersion != nil {
			v.Tags = *g.tagSource.TagVersion
		}
		if g.userSource != nil && g.userSource.UserStoreVersion != nil {
			v.UserStore = *g.userSource.UserStoreVersion
		}
	}
	return v
}

func (v View) Evaluate(req model.AccessRequest) (model.AccessResult, error) {
	prepared, err := v.PrepareAccess(req)
	if err != nil {
		return model.AccessResult{}, err
	}
	return prepared.Evaluate()
}

func (p PreparedAccess) Evaluate() (model.AccessResult, error) {
	v, req := p.view, p.request
	if v.state == nil {
		return model.AccessResult{}, ErrNotReady
	}
	result, zone, err := v.state.zones.evaluate(req, req.Tags)
	if err != nil {
		return model.AccessResult{}, err
	}
	result, err = v.state.applyAudit(req, v.state.initialAudit(req, result))
	if err == nil {
		v.recordAudit(req, result, zone)
	}
	return result, err
}

func (s *Store) EvaluateTransform(req model.AccessRequest, kind int) (model.TransformResult, error) {
	return s.View().EvaluateTransform(req, kind)
}

func (v View) EvaluateTransform(req model.AccessRequest, kind int) (model.TransformResult, error) {
	prepared, err := v.PrepareAccess(req)
	if err != nil {
		return model.TransformResult{}, err
	}
	return prepared.EvaluateTransform(kind)
}

func (p PreparedAccess) EvaluateTransform(kind int) (model.TransformResult, error) {
	v, req := p.view, p.request
	if v.state == nil {
		return model.TransformResult{}, ErrNotReady
	}
	result, zone, err := v.state.zones.evaluateTransform(req, kind)
	if err != nil {
		return model.TransformResult{}, err
	}
	// The typed base-plugin entry points deliver to the handler before their
	// final evaluateAuditPolicies call. ACCESS delivers afterwards.
	result.AccessResult = v.state.initialAudit(req, result.AccessResult)
	v.recordAudit(req, result.AccessResult, zone)
	result.AccessResult, err = v.state.applyAudit(req, result.AccessResult)
	if err != nil {
		return model.TransformResult{}, err
	}
	return result, nil
}

func (v View) prepare(req model.AccessRequest) (model.AccessRequest, error) {
	state := v.state
	if len(req.UserRoles) != 0 {
		return req, errors.New("userRoles are determined by the installed Ranger roles snapshot")
	}
	if len(v.delegatedRoles) > 0 {
		req.UserRoles = v.delegatedRoles
	}
	if req.AccessTime == nil {
		req.AccessTime = &model.AccessTime{Time: time.Now()}
	}
	processed, err := state.processor.PreProcess(req)
	if err != nil {
		return model.AccessRequest{}, err
	}
	processed.SuperUser = state.superPrincipals.Contains(processed.User, processed.UserGroups)
	processed.FallbackSupported = state.options.FallbackSupported
	return processed, nil
}

func (state *generation) initialAudit(req model.AccessRequest, result model.AccessResult) model.AccessResult {
	// RangerPolicyRepository recognizes these two exact strings. Every
	// other value keeps the repository's policy-based audit decision.
	if mode := state.policySource.AuditMode; mode != nil {
		switch *mode {
		case "audit-all":
			result.IsAudited = true
		case "audit-none":
			result.IsAudited = false
		}
	}
	if state.auditExclusions.Matches(req) {
		result.IsAudited = false
	}
	return result
}

func (state *generation) applyAudit(req model.AccessRequest, result model.AccessResult) (model.AccessResult, error) {
	override, err := state.tagAudit.Tags(req, result, req.Tags)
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
