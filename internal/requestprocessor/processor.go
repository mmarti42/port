// Package requestprocessor ports RangerDefaultRequestProcessor.preProcess from
// Apache Ranger 2.9.0 (0aad6958efb0bd40b1fcac28a7cab2837e80e20e). Configuration
// is immutable per installed generation, so normalization and enrichment use
// the same user store, role mapping, zones and tags as policy evaluation.
package requestprocessor

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

const (
	UsernameCase      = "ranger.plugins.conf.ldap.username.caseconversion"
	GroupnameCase     = "ranger.plugins.conf.ldap.groupname.caseconversion"
	UsernameRegex     = "ranger.plugins.conf.mapping.username.regex"
	GroupnameRegex    = "ranger.plugins.conf.mapping.groupname.regex"
	UsernameHandler   = "ranger.plugins.conf.mapping.username.handler"
	GroupnameHandler  = "ranger.plugins.conf.mapping.groupname.handler"
	RegexSeparator    = "ranger.plugins.conf.mapping.regex.separator"
	RegexHandlerClass = "org.apache.ranger.ugsyncutil.transform.RegEx"
	Preprocessed      = "ISREQUESTPREPROCESSED"
)

type Options struct {
	NameCaseLocale                       NameCaseLocale
	NameTransformation                   bool
	ConvertEmailToUsername               bool
	UseRangerGroups, UseOnlyRangerGroups bool
	UseForwardedIPAddress                bool
	TrustedProxyAddresses                []string
	ClusterName, ClusterType             string
}

type Roles interface {
	RolesForUserAndGroups(string, []string) []string
}
type Zones interface {
	ZonesForResourceAndChildren(model.AccessResource) ([]string, error)
}
type Enricher interface {
	Enrich(model.AccessRequest) ([]model.TagForEval, error)
}
type ContextEnricher interface {
	EnrichContext(*model.AccessRequest) error
}
type Environment struct {
	UserStore        *model.RangerUserStore
	Roles            Roles
	Zones            Zones
	Enricher         Enricher
	ContextEnrichers []ContextEnricher
}

type Processor struct {
	options                 Options
	environment             Environment
	userCase, groupCase     string
	userMapper, groupMapper *mapper
	emailToUser             map[string]string
	ambiguousEmail          map[string]bool
	userGroups              map[string][]string
	userNameIdentities      map[string]model.JavaStringIdentity
}

func New(options Options, config map[string]*string, environment Environment) (*Processor, error) {
	environment.ContextEnrichers = slices.Clone(environment.ContextEnrichers)
	options.TrustedProxyAddresses = slices.Clone(options.TrustedProxyAddresses)
	for index, address := range options.TrustedProxyAddresses {
		options.TrustedProxyAddresses[index] = strings.TrimSpace(address)
	}
	p := &Processor{options: options, environment: environment, userGroups: make(map[string][]string)}
	p.userCase = configValue(config, UsernameCase)
	p.groupCase = configValue(config, GroupnameCase)
	var err error
	for _, key := range []string{UsernameHandler, GroupnameHandler} {
		if name := config[key]; name != nil && *name != RegexHandlerClass {
			return nil, fmt.Errorf("unsupported name mapping handler %q", *name)
		}
	}
	if options.NameTransformation {
		p.userMapper, err = newMapper(UsernameHandler, UsernameRegex, config)
		if err != nil {
			return nil, err
		}
		p.groupMapper, err = newMapper(GroupnameHandler, GroupnameRegex, config)
		if err != nil {
			return nil, err
		}
	}
	if environment.UserStore != nil {
		for user, groups := range environment.UserStore.UserGroupMapping {
			p.userGroups[user] = slices.Clone(groups)
		}
		if options.ConvertEmailToUsername {
			p.emailToUser = environment.UserStore.UsersByEmail()
			p.ambiguousEmail = environment.UserStore.AmbiguousRetrievedEmails()
			p.userNameIdentities = environment.UserStore.UserNameStringIdentities()
		}
	}
	return p, nil
}

// PreProcess follows Java's order: IP/cluster, name transforms, email mapping,
// Ranger groups, context tokens, roles, zones, enrichers and processed marker.
// A copied request is returned; maps/slices belonging to the caller are never
// modified. Only the JSON-inaccessible in-memory marker skips preprocessing;
// an externally supplied Java context marker cannot disable enrichment.
func (p *Processor) PreProcess(request model.AccessRequest) (model.AccessRequest, error) {
	if request.Preprocessed {
		return request, nil
	}
	request.Context = maps.Clone(request.Context)
	if request.Context == nil {
		request.Context = make(map[string]any)
	}
	request.UserGroups = slices.Clone(request.UserGroups)
	request.UserRoles = slices.Clone(request.UserRoles)
	request.ForwardedIPAddresses = slices.Clone(request.ForwardedIPAddresses)
	request.UserStore = p.environment.UserStore
	if !request.HasClientIP() {
		p.extractIP(&request)
	}
	if request.ClusterName == "" && !request.ClusterNameSpecified {
		request.ClusterName = p.options.ClusterName
		request.ClusterNameSpecified = true
	}
	if request.ClusterType == "" && !request.ClusterTypeSpecified {
		request.ClusterType = p.options.ClusterType
		request.ClusterTypeSpecified = true
	}
	if p.options.NameTransformation {
		before := request.User
		request.User = p.options.NameCaseLocale.convertCase(request.User, p.userCase)
		traceIdentity := request.UserStringIdentity.Known() || request.ActionStringIdentity.Known()
		if traceIdentity && before != request.User {
			request.UserStringIdentity = model.FreshJavaString(request.User)
		}
		if p.userMapper != nil {
			var err error
			var identity *model.JavaStringIdentity
			if traceIdentity {
				identity = &request.UserStringIdentity
			}
			request.User, err = p.userMapper.transformTracked(request.User, identity)
			if err != nil {
				return model.AccessRequest{}, err
			}
		}
		transformGroups := caseEnabled(p.groupCase) || p.groupMapper != nil
		if transformGroups {
			request.UserGroups = request.GroupArrayNames()
			request.NullUserGroup = false
		}
		if transformGroups && len(request.UserGroups) != 0 {
			// Ranger 2.9 calls nameTransformer.transform unconditionally in
			// this branch. Report its null-mapper failure without a Go panic.
			if p.groupMapper == nil {
				return model.AccessRequest{}, fmt.Errorf("group case conversion requires a configured group name mapper (Ranger 2.9 null-mapper branch)")
			}
			for index, group := range request.UserGroups {
				mapped, err := p.groupMapper.transform(p.options.NameCaseLocale.convertCase(group, p.groupCase))
				if err != nil {
					return model.AccessRequest{}, err
				}
				request.UserGroups[index] = mapped
			}
			request.UserGroups = model.JavaStringSet(request.UserGroups, 16)
			request.UserGroupsInSetOrder = true
		}
	}
	if p.options.ConvertEmailToUsername {
		if at := strings.IndexByte(request.User, '@'); at > 0 {
			if p.ambiguousEmail[request.User] {
				return model.AccessRequest{}, errors.New("multiple retrieved users share this email and their Java iteration order is unknown")
			}
			user := p.emailToUser[request.User]
			if model.JavaBlank(user) {
				user = request.User[:at]
				if request.UserStringIdentity.Known() || request.ActionStringIdentity.Known() {
					request.UserStringIdentity = model.FreshJavaString(user)
				}
			} else {
				request.UserStringIdentity = p.userNameIdentities[user]
			}
			request.User = user
		}
	}
	if p.options.UseRangerGroups {
		groups := p.userGroups[request.User]
		if p.options.UseOnlyRangerGroups {
			request.NullUserGroup = false
			request.UserGroupsInSetOrder = true
			request.UserGroups = slices.Clone(groups)
			if request.UserGroups == nil {
				request.UserGroups = []string{}
			}
		} else if len(groups) != 0 && request.NullUserGroup {
			request.MergeNullableGroups(groups)
		} else if len(groups) != 0 {
			requested := request.GroupArrayNames()
			// Ranger copies the effective request Set before adding the
			// already prepared UserStore Set, including its collision order.
			request.UserGroups = model.JavaStringSet(append(requested, groups...), max(16, len(requested)*4/3+1))
			request.UserGroupsInSetOrder = true
		}
	}
	request.Context["token:USER"] = request.User
	if request.Resource.OwnerUser != nil && *request.Resource.OwnerUser != "" {
		request.Context["token:OWNER"] = *request.Resource.OwnerUser
	}
	if len(request.UserRoles) == 0 && p.environment.Roles != nil {
		request.UserRoles = p.environment.Roles.RolesForUserAndGroups(request.User, request.UserGroups)
	}
	if len(request.UserRoles) != 0 {
		request.Context["token:ROLES"] = slices.Clone(request.UserRoles)
	}
	if p.environment.Zones != nil {
		zones, err := p.environment.Zones.ZonesForResourceAndChildren(request.Resource)
		if errors.Is(err, model.ErrJavaScriptDisabled) {
			request.DisabledServiceScript = true
		} else if err != nil {
			return model.AccessRequest{}, err
		}
		request.ResourceZones = slices.Clone(zones)
		request.Context["RESOURCE_ZONE_NAMES"] = slices.Clone(zones)
	} else {
		request.ResourceZones = nil
		request.Context["RESOURCE_ZONE_NAMES"] = nil
	}
	request.Tags, request.CurrentTag = nil, nil
	if p.environment.Enricher != nil {
		tags, err := p.environment.Enricher.Enrich(request)
		if err != nil {
			return model.AccessRequest{}, err
		}
		request.Tags = tags
	}
	for _, enricher := range p.environment.ContextEnrichers {
		if err := enricher.EnrichContext(&request); err != nil {
			return model.AccessRequest{}, err
		}
	}
	request.Context[Preprocessed] = true
	request.Preprocessed = true
	return request, nil
}

func (p *Processor) extractIP(request *model.AccessRequest) {
	ip, present := request.RemoteIPAddress, request.RemoteIPAddress != "" || request.RemoteIPSpecified
	if !present {
		ip, present = request.ClientIPAddress, request.HasClientIP()
	}
	if p.options.UseForwardedIPAddress && len(request.ForwardedIPAddresses) != 0 {
		if len(p.options.TrustedProxyAddresses) == 0 || (ip != "" && slices.Contains(p.options.TrustedProxyAddresses, ip)) {
			ip = request.ForwardedIPAddresses[0]
			present = true
		}
	}
	request.ClientIPAddress, request.ClientIPSpecified = ip, present
}

func configValue(config map[string]*string, key string) string {
	if value := config[key]; value != nil {
		return *value
	}
	return ""
}
func caseEnabled(mode string) bool {
	return strings.EqualFold(mode, "lower") || strings.EqualFold(mode, "upper")
}
func (locale NameCaseLocale) convertCase(value, mode string) string {
	if strings.EqualFold(mode, "lower") {
		return locale.mapName(value, false)
	}
	if strings.EqualFold(mode, "upper") {
		return locale.mapName(value, true)
	}
	return value
}
