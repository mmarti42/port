// Package userstoreretriever implements Ranger's multi-source user attribute retriever.
package userstoreretriever

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/requestprocessor"
)

const ClassName = "org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever"

type Environment struct {
	HTTPClient         *http.Client
	ResourceDir        string
	GetRolesIfUpdated  func(ctx context.Context, lastVersion, lastActivationMillis int64) (*model.RangerRoles, error)
	DecodedRoleMembers bool // role member names came from deserialized JSON String values
	Now                func() time.Time
	// Source option names in the order they were decoded from JSON. HashMap
	// uses insertion order within a bucket when different names collide.
	OptionOrder []string
}

type source struct {
	name, kind string
	options    map[string]string
}

type Retriever struct {
	mu        sync.Mutex
	sources   []source
	usesRoles bool
	env       Environment
	roles     *model.RangerRoles
	store     *model.RangerUserStore
}

type attributes = map[string]map[string]string

var sourcePrefix = regexp.MustCompile(`[a-zA-Z_0-9]+_`)
var roleKey = regexp.MustCompile(`[0-9]+_role`)

func New(options map[string]*string, env Environment) (*Retriever, error) {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.HTTPClient == nil {
		env.HTTPClient = http.DefaultClient
	}
	r := &Retriever{env: env}
	names := make([]string, 0, len(options))
	seen := make(map[string]bool)
	for _, name := range append(slices.Clone(env.OptionOrder), slices.Sorted(maps.Keys(options))...) {
		if _, exists := options[name]; !exists || !strings.HasPrefix(name, "retriever") || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	model.JavaHashMapOrder(names)
	for _, name := range names {
		if options[name] == nil {
			return nil, fmt.Errorf("retriever %q: null options", name)
		}
		// toRetrieverOptions removes Java ASCII regex whitespace, then feeds
		// comma-delimited lines to Properties.load(Reader).
		raw := strings.Map(func(r rune) rune {
			if strings.ContainsRune(" \t\r\n\f\v", r) {
				return -1
			}
			return r
		}, *options[name])
		fields, err := properties(strings.ReplaceAll(raw, ",", "\n"))
		if err != nil {
			return nil, fmt.Errorf("retriever %q: %w", name, err)
		}
		r.sources = append(r.sources, source{name: name, kind: sourcePrefix.ReplaceAllString(name, ""), options: fields})
		r.usesRoles = r.usesRoles || roleKey.MatchString(name)
	}
	return r, nil
}

func (r *Retriever) UsesRoles() bool { return r.usesRoles }

// Refresh returns an immutable user store. An attribute retrieval error leaves
// the previous pointer and version valid. A failed role lookup retains the old
// roles and still allows successful attribute sources to produce a new store.
func (r *Retriever) Refresh(ctx context.Context, lastActivationMillis int64) (*model.RangerUserStore, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var roleErr error
	if r.usesRoles && r.env.GetRolesIfUpdated != nil {
		version := int64(-1)
		if r.roles != nil && r.roles.RoleVersion != nil {
			version = *r.roles.RoleVersion
		}
		roles, err := r.env.GetRolesIfUpdated(ctx, version, lastActivationMillis)
		if err != nil {
			roleErr = fmt.Errorf("retrieve roles: %w", err)
		} else if roles != nil {
			r.roles = roles
		}
	}
	rows := newSourceMaps()
	for _, src := range r.sources {
		var values attributes
		var err error
		var ordered model.RetrievedReferences
		origin := model.RetrievedFresh
		switch src.kind {
		case "api":
			if _, ok := src.options["userStoreURL"]; ok {
				origin = model.RetrievedFieldName
			}
			values, err = r.fromAPI(ctx, src, &ordered)
		case "role":
			values, err = r.fromRoles(src, &ordered)
			if !r.env.DecodedRoleMembers {
				origin = model.RetrievedUnknown
			}
		default:
			err = fmt.Errorf("unrecognized source kind %q", src.kind)
		}
		if err != nil {
			return r.store, errors.Join(roleErr, fmt.Errorf("retriever %s: %w", src.name, err))
		}
		rows.merge(values, ordered, origin)
	}
	r.store = model.NewRetrievedUserStore(r.env.Now(), rows.values).WithRetrievedReferences(rows.references())
	return r.store, roleErr
}

func (r *Retriever) fromAPI(ctx context.Context, s source, order *model.RetrievedReferences) (attributes, error) {
	attr, ok := s.options["attrName"]
	if !ok {
		return nil, errors.New("missing attrName")
	}
	if endpoint, ok := s.options["userStoreURL"]; ok {
		conf, ok := s.options["configFile"]
		if !ok {
			conf = "/var/ranger/security/" + attr + ".conf"
		}
		return r.fromURL(ctx, endpoint, conf, order)
	}
	if path, ok := s.options["dataFile"]; ok {
		return fromFile(path, r.env.ResourceDir, attr, order)
	}
	return nil, errors.New("expected userStoreURL or dataFile")
}

func (r *Retriever) fromRoles(s source, order *model.RetrievedReferences) (attributes, error) {
	attr, exists := s.options["attrName"]
	if !exists {
		attr = "null"
	} // StringBuilder.append(null)
	prefix := attr + "."
	pattern, err := requestprocessor.CompileJavaPattern("^.*"+prefix+".*$", false)
	if err != nil {
		return nil, err
	}
	out := make(attributes)
	if r.roles == nil {
		return out, nil
	}
	project := func(user string, names []string) error {
		var values []string
		for _, name := range names {
			matched, found, err := pattern.Find(name)
			if err != nil {
				return err
			}
			if found {
				values = append(values, strings.ReplaceAll(matched, prefix, ""))
			}
		}
		if len(values) > 0 {
			out[user] = map[string]string{attr: strings.Join(values, ",")}
		}
		return nil
	}
	if decoded := r.roles.OrderedRoleUsers(); decoded != nil {
		for user, grants := range decoded {
			if err := project(user, grants); err != nil {
				return nil, err
			}
			if out[user] != nil {
				order.Users = append(order.Users, user)
			}
		}
		model.JavaHashMapOrder(order.Users)
		return out, nil
	}
	// RangerRolesUtil.getUserRoleMapping() includes inherited roles and
	// excludes grants through groups, including the conventional public group.
	// Keep assignment order for Java HashSet bucket ties.
	roles := *r.roles
	roles.RangerRoles = slices.Clone(roles.RangerRoles)
	users := make(map[string]bool)
	for i, role := range roles.RangerRoles {
		roles.RangerRoles[i].Groups = nil
		for _, member := range role.Users {
			users[member.Name] = true
		}
	}
	idx := model.NewRoleIndex(&roles)
	for user := range users {
		membership := idx.RolesForUserAndGroups(user, nil)
		names := make([]string, 0, len(membership))
		seen := make(map[string]bool)
		for _, role := range roles.RangerRoles {
			if _, found := slices.BinarySearch(membership, role.Name); found && !seen[role.Name] {
				names = append(names, role.Name)
				seen[role.Name] = true
			}
		}
		model.JavaHashMapOrder(names)
		if err := project(user, names); err != nil {
			return nil, err
		}
	}
	order.Users = roleSourceOrder(roles.RangerRoles, out)
	return out, nil
}
