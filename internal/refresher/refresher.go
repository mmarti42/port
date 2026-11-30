// Package refresher installs complete Ranger downloads as a single policy-store generation.
package refresher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

// Refresher serializes refresh attempts. The store continues serving its last
// accepted generation while independent Admin endpoints are being queried.
type Refresher struct {
	namedFiles    *namedFiles
	userStoreFile string
	userResources string
	multiUsers    map[string]*multiUserSource
	deltas        DeltaOptions
	client        *adminclient.Client
	store         *policystore.Store
	mu            sync.Mutex
	activated     policystore.Versions
}

func New(client *adminclient.Client, store *policystore.Store) *Refresher {
	return &Refresher{client: client, store: store}
}

type DeltaOptions struct{ Policies, Tags bool }

type Config struct {
	Deltas DeltaOptions
	// UserStoreFile supplies an already merged RangerUserStore for multi-source
	// installations. The other three components continue to use Ranger Admin.
	UserStoreFile string
	// UserStoreResourceDir supplies resources otherwise loaded from Java's classpath.
	UserStoreResourceDir string
}

// NewWithDeltas selects incremental protocols for conditional downloads.
// Full snapshots remain the bootstrap and recovery path.
func NewWithDeltas(client *adminclient.Client, store *policystore.Store, opts DeltaOptions) *Refresher {
	return NewWithConfig(client, store, Config{Deltas: opts})
}

func NewWithConfig(client *adminclient.Client, store *policystore.Store, cfg Config) *Refresher {
	return &Refresher{client: client, store: store, deltas: cfg.Deltas,
		userStoreFile: cfg.UserStoreFile, userResources: cfg.UserStoreResourceDir}
}

func fetch[T any](call func(context.Context, int64, int64) (adminclient.Result[T], error), ctx context.Context, version, activated int64, output *[]byte) error {
	r, err := call(ctx, version, activated)
	if err == nil && !r.NotModified {
		*output = r.RawJSON
	}
	return err
}

// Refresh retains unchanged documents after 304 and advances the version used
// in the next GET only after the entire candidate generation is published.
func (r *Refresher) Refresh(ctx context.Context) (result error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	base := r.store.View()
	versions := base.Versions()
	var docs policystore.Documents
	if r.namedFiles != nil {
		return r.refreshNamedFiles(ctx, base)
	}
	if r.client == nil {
		diagnostic, err := r.fetchUsers(ctx, base, &docs, nil)
		if err != nil || docs.MultiUserStores == nil {
			return errors.Join(diagnostic, err)
		}
		return errors.Join(diagnostic, r.store.InstallUpdate(base, docs))
	}
	var errs [3]error
	var tagDiagnostic error
	var initializedFromTagCache bool
	defer func() {
		if tagDiagnostic != nil {
			result = errors.Join(result, componentError("tags", tagDiagnostic))
		}
	}()
	var wg sync.WaitGroup
	wg.Go(func() {
		if r.deltas.Policies {
			errs[0] = fetch(r.client.PolicyChanges, ctx, versions.Policies, r.activated.Policies, &docs.Policies)
		} else {
			errs[0] = fetch(r.client.Policies, ctx, versions.Policies, r.activated.Policies, &docs.Policies)
		}
		if errs[0] == nil {
			initializedFromTagCache, tagDiagnostic, errs[2] = r.fetchTags(ctx, base, docs.Policies, &docs.Tags)
		}
	})
	wg.Go(func() { errs[1] = fetch(r.client.Roles, ctx, versions.Roles, r.activated.Roles, &docs.Roles) })
	wg.Wait()
	if errors.Is(errs[0], adminclient.ErrServiceNotFound) {
		errs[0] = errors.Join(errs[0], r.store.UninstallIfCurrent(base))
		r.activated = policystore.Versions{}
	}
	if errs[0] != nil || errs[2] != nil {
		return errors.Join(componentError("policies", errs[0]), componentError("tags", errs[2]))
	}
	// RangerRolesProvider retains the last roles after a rejected Admin
	// document. The policy provider can publish independently, including on
	// startup when there is no cached role version.
	var roleDiagnostic error
	if errors.Is(errs[1], model.ErrRoleOptionNumber) {
		roleDiagnostic = componentError("roles", errs[1])
		errs[1] = nil
	}
	diagnostic, err := r.fetchUsers(ctx, base, &docs, errs[1])
	diagnostic = errors.Join(roleDiagnostic, diagnostic)
	if err != nil {
		return err
	}
	if docs.Policies == nil && docs.Roles == nil && docs.Tags == nil && docs.UserStore == nil && docs.MultiUserStores == nil {
		if !r.store.Ready() {
			return policystore.ErrNotReady
		}
		if initializedFromTagCache {
			r.activated.Tags = time.Now().UnixMilli()
		}
		if r.activated.UserStore == 0 && base.AdminUserStoreVersion() >= 0 {
			r.activated.UserStore = time.Now().UnixMilli()
		}
		return diagnostic
	}
	if err := r.store.InstallUpdate(base, docs); err != nil {
		replacePolicies := r.deltas.Policies && docs.Policies != nil && versions.Policies >= 0
		replaceTags := r.deltas.Tags && docs.Tags != nil && versions.Tags >= 0
		if (!replacePolicies && !replaceTags) || errors.Is(err, policystore.ErrGenerationChanged) {
			return err
		}
		if replacePolicies {
			full, downloadErr := r.client.Policies(ctx, -1, 0)
			if errors.Is(downloadErr, adminclient.ErrServiceNotFound) {
				r.activated = policystore.Versions{}
				return errors.Join(downloadErr, r.store.UninstallIfCurrent(base))
			}
			if downloadErr != nil || full.Document == nil {
				return errors.Join(err, downloadErr)
			}
			// A recovery download can change the enricher list carried in the
			// rejected delta. Re-select UserStores and their publication origins.
			docs = policystore.Documents{Policies: full.RawJSON, Roles: docs.Roles, Tags: docs.Tags}
			diagnostic, downloadErr = r.fetchUsers(ctx, base, &docs, errs[1])
			if downloadErr != nil {
				return errors.Join(err, downloadErr)
			}
			needTags, selectErr := base.NeedsAdminTags(docs.Policies)
			if selectErr != nil {
				return selectErr
			}
			if !needTags {
				docs.Tags, replaceTags = nil, false
			} else if !replaceTags && docs.Tags == nil {
				var tagErr error
				initializedFromTagCache, tagDiagnostic, tagErr = r.fetchTags(ctx, base, docs.Policies, &docs.Tags)
				if tagErr != nil {
					return componentError("tags", tagErr)
				}
			}
		}
		if replaceTags {
			full, downloadErr := r.client.Tags(ctx, -1, 0)
			if downloadErr != nil || full.Document == nil {
				return errors.Join(err, downloadErr)
			}
			docs.Tags = full.RawJSON
		}
		if retryErr := r.store.InstallUpdate(base, docs); retryErr != nil {
			return errors.Join(err, retryErr)
		}
	}
	now := time.Now().UnixMilli()
	if docs.Policies != nil {
		r.activated.Policies = now
	}
	if docs.Roles != nil {
		r.activated.Roles = now
	}
	if docs.Tags != nil || initializedFromTagCache {
		r.activated.Tags = now
	}
	if docs.UserStore != nil || r.activated.UserStore == 0 && r.store.View().AdminUserStoreVersion() >= 0 {
		r.activated.UserStore = now
	}
	return diagnostic
}

func componentError(component string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("refresh %s: %w", component, err)
}

func (r *Refresher) fetchTags(ctx context.Context, base policystore.View, policies []byte, out *[]byte) (loadedCache bool, diagnostic, fatal error) {
	plan, err := base.TagDownload(policies)
	if err != nil || !plan.Needed {
		return false, nil, err
	}
	tags := r.client.Tags
	version, activation := base.Versions().Tags, r.activated.Tags
	newRetriever := plan.ExplicitAdmin && (plan.NewRetriever || activation == 0)
	if !base.UsesAdminTags() || newRetriever {
		version, activation = -1, 0
	}
	if r.deltas.Tags && (plan.ExplicitAdmin || base.UsesAdminTags()) {
		tags = r.client.TagChanges
	}
	err = fetch(tags, ctx, version, activation, out)
	loadedCache = newRetriever && plan.CachedAdmin && *out == nil
	var failure *adminclient.HTTPError
	var syntax *json.SyntaxError
	if plan.ExplicitAdmin && ctx.Err() == nil {
		// A fresh RangerAdminTagRetriever serves the resource repository after
		// Admin returns 403 or 500. It retries from -1 until it receives tags.
		if errors.As(err, &failure) && (plan.CachedAdmin ||
			failure.StatusCode == http.StatusForbidden || failure.StatusCode == http.StatusInternalServerError) {
			return loadedCache, err, nil
		}
		// An existing tag document still applies if its replacement is unreadable.
		if plan.CachedAdmin && (errors.As(err, &syntax) || errors.Is(err, io.ErrUnexpectedEOF)) {
			return loadedCache, err, nil
		}
	}
	return loadedCache && err == nil, nil, err
}

// Run attempts an immediate download followed by periodic conditional
// downloads until the caller cancels ctx. report receives recoverable errors.
func (r *Refresher) Run(ctx context.Context, interval time.Duration, report func(error)) error {
	if interval <= 0 {
		return errors.New("refresh interval must be positive")
	}
	for ctx.Err() == nil {
		if err := r.Refresh(ctx); err != nil && ctx.Err() == nil && report != nil {
			report(err)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return ctx.Err()
}
