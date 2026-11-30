package refresher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/userstoreretriever"
)

// A fresh MultiSource starts at -1 even when the ordinary policy plugin has
// restored roles. Every MultiSource role retriever has its own download state.
type multiUserSource struct {
	retriever *userstoreretriever.Retriever
	roles     *model.RangerRoles
	last      *model.RangerUserStore
}

// NewLocal uses the configured external user sources with policies and roles
// supplied by files or the last accepted cache. It never contacts Ranger Admin.
func NewLocal(store *policystore.Store, resourceDir string) *Refresher {
	return &Refresher{store: store, userResources: resourceDir}
}

// LoadFiles initializes a local policy generation. Explicit materialized users
// take precedence over retrieval. Separate a recoverable source error from a
// failed install so the caller can report it while using the published view.
func (r *Refresher) LoadFiles(ctx context.Context, policies, roles, tags, users string) (diagnostic, fatal error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	base := r.store.View()
	docs, err := policystore.ReadFiles(policies, roles, tags, users)
	if err != nil {
		return nil, err
	}
	docs.MaterializedUserStore = docs.UserStore != nil
	if !docs.MaterializedUserStore {
		diagnostic, err = r.fetchUsers(ctx, base, &docs, nil)
	}
	if err != nil {
		return diagnostic, err
	}
	return diagnostic, r.store.InstallLocalIfCurrent(base, docs)
}

func (s *multiUserSource) rolesIfUpdated(_ context.Context, version, _ int64) (*model.RangerRoles, error) {
	if s.roles != nil && s.roles.RoleVersion != nil && *s.roles.RoleVersion == version {
		return nil, nil
	}
	return s.roles, nil
}

func (r *Refresher) fetchRoleUserMapping(ctx context.Context, version, activation int64) (*model.RangerRoles, error) {
	reply, err := r.client.Roles(ctx, version, activation)
	if err != nil || reply.NotModified {
		return nil, err
	}
	return reply.Document, nil
}

// fetchUsers returns a recoverable source diagnostic separately from a fatal
// download/configuration error. Ranger publishes successful sources while a
// failing multi-source enricher keeps its own last accepted document.
func (r *Refresher) fetchUsers(ctx context.Context, base policystore.View, docs *policystore.Documents, roleErr error) (diagnostic, fatal error) {
	if r.userStoreFile != "" {
		if roleErr != nil {
			return nil, componentError("roles", roleErr)
		}
		raw, err := os.ReadFile(r.userStoreFile)
		if err != nil {
			return nil, componentError("user store", err)
		}
		if !base.HasUserStoreDocument(raw) {
			docs.UserStore = raw
			docs.MaterializedUserStore = true
		}
		return nil, nil
	}
	sources, err := base.UserStoreSources(docs.Policies)
	if err != nil {
		return nil, componentError("user store configuration", err)
	}
	hasMulti := slices.ContainsFunc(sources, func(source policystore.UserStoreSource) bool { return source.Key != "" })
	if roleErr != nil && !hasMulti {
		return nil, componentError("roles", roleErr)
	}
	admin := slices.IndexFunc(sources, func(source policystore.UserStoreSource) bool { return source.Key == "" && !source.MaterializedOnly })
	if r.client != nil && admin >= 0 {
		diagnostic, fatal = r.fetchAdminUsers(ctx, base, docs, sources[admin].NewRepository)
		if fatal != nil {
			return nil, fatal
		}
	}
	if !hasMulti {
		r.multiUsers = nil
		return diagnostic, nil
	}
	var roles *model.RangerRoles
	roleDocument := docs.Roles
	if roleDocument == nil && r.namedFiles != nil {
		roleDocument = r.namedFiles.files[1].cached
	}
	if r.client == nil && roleDocument != nil {
		roles, err = model.ParseRetrievedRoles(roleDocument, model.EmbeddedRoleReader)
		if err != nil {
			return nil, componentError("roles", err)
		}
	}
	diagnostic = errors.Join(diagnostic, componentError("roles", roleErr))
	next := make(map[string]*multiUserSource)
	rawStores := make(map[string]json.RawMessage)
	changed := false
	for _, source := range sources {
		if source.Key == "" {
			continue
		}
		s := r.multiUsers[source.Key]
		if s == nil {
			s = new(multiUserSource)
			readRoles := s.rolesIfUpdated
			if r.client != nil {
				readRoles = r.fetchRoleUserMapping
			}
			s.retriever, err = userstoreretriever.New(source.Options, userstoreretriever.Environment{
				ResourceDir: r.userResources, OptionOrder: source.OptionOrder, GetRolesIfUpdated: readRoles, DecodedRoleMembers: true,
				HTTPClient: &http.Client{Timeout: adminclient.DefaultTimeout},
			})
			if err != nil {
				return nil, componentError("multi-source user store configuration", err)
			}
		}
		s.roles = roles
		next[source.Key] = s
		store, fetchErr := s.retriever.Refresh(ctx, r.activated.UserStore)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		previous := base.MultiUserDocument(source.Key)
		raw := previous
		if store != nil && (fetchErr == nil || store != s.last) {
			raw, err = docs.RetrievedUser(source.Key, store)
			if err != nil {
				return nil, fmt.Errorf("encode multi-source user store: %w", err)
			}
		} else {
			docs.RetainRetrievedUser(source.Key)
		}
		s.last = store
		diagnostic = errors.Join(diagnostic, componentError("multi-source user store", fetchErr))
		rawStores[source.Key] = raw
		changed = changed || !bytes.Equal(raw, previous)
	}
	r.multiUsers = next
	if changed || docs.Policies != nil {
		docs.MultiUserStores = rawStores
	}
	return diagnostic, nil
}

func (r *Refresher) fetchAdminUsers(ctx context.Context, base policystore.View, docs *policystore.Documents, newRepository bool) (diagnostic, fatal error) {
	version, activation := base.AdminUserStoreVersion(), r.activated.UserStore
	starting := newRepository || activation == 0
	if starting || version < 0 {
		version, activation = -1, 0
	}
	err := fetch(r.client.UserStore, ctx, version, activation, &docs.UserStore)
	if err != nil {
		var status *adminclient.HTTPError
		if ctx.Err() != nil || !errors.As(err, &status) {
			return nil, componentError("user store", err)
		}
		if status.StatusCode != http.StatusForbidden && (status.StatusCode < 500 || status.StatusCode >= 600) {
			return nil, componentError("user store", err)
		}
		diagnostic = componentError("user store", err)
	}
	if docs.UserStore != nil {
		return nil, nil
	}
	// A new repository loads the durable Admin document. A running receiver
	// keeps its current object, including a transient version -1. RestoreCache
	// already published its decoded generation before the first periodic poll.
	if newRepository {
		if !base.RestoreAdminUserStore(docs) {
			return nil, diagnostic
		}
	} else if !base.HasActiveAdminUserStore() {
		return nil, diagnostic
	}
	return diagnostic, nil
}
