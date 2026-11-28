// Package refresher installs complete Ranger downloads as a single policy-store generation.
package refresher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/policystore"
)

// Refresher serializes refresh attempts. The store continues serving its last
// accepted generation while independent Admin endpoints are being queried.
type Refresher struct {
	userStoreFile string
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
}

// NewWithDeltas selects incremental protocols for conditional downloads.
// Full snapshots remain the bootstrap and recovery path.
func NewWithDeltas(client *adminclient.Client, store *policystore.Store, opts DeltaOptions) *Refresher {
	return NewWithConfig(client, store, Config{Deltas: opts})
}

func NewWithConfig(client *adminclient.Client, store *policystore.Store, cfg Config) *Refresher {
	return &Refresher{client: client, store: store, deltas: cfg.Deltas, userStoreFile: cfg.UserStoreFile}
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
func (r *Refresher) Refresh(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	base := r.store.View()
	versions := base.Versions()
	var docs policystore.Documents
	var errs [4]error
	var wg sync.WaitGroup
	wg.Go(func() {
		if r.deltas.Policies {
			errs[0] = fetch(r.client.PolicyChanges, ctx, versions.Policies, r.activated.Policies, &docs.Policies)
		} else {
			errs[0] = fetch(r.client.Policies, ctx, versions.Policies, r.activated.Policies, &docs.Policies)
		}
		if errs[0] == nil {
			errs[2] = r.fetchTags(ctx, base, docs.Policies, &docs.Tags)
		}
	})
	wg.Go(func() { errs[1] = fetch(r.client.Roles, ctx, versions.Roles, r.activated.Roles, &docs.Roles) })
	wg.Go(func() {
		if r.userStoreFile == "" {
			errs[3] = fetch(r.client.UserStore, ctx, versions.UserStore, r.activated.UserStore, &docs.UserStore)
			return
		}
		raw, err := os.ReadFile(r.userStoreFile)
		if err != nil {
			errs[3] = err
		} else if !base.HasUserStoreDocument(raw) {
			docs.UserStore = raw
		}
	})
	wg.Wait()
	if errors.Is(errs[0], adminclient.ErrServiceNotFound) {
		errs[0] = errors.Join(errs[0], r.store.UninstallIfCurrent(base))
		r.activated = policystore.Versions{}
	}
	for i, err := range errs {
		if err != nil {
			return fmt.Errorf("refresh %s: %w", []string{"policies", "roles", "tags", "user store"}[i], err)
		}
	}
	if docs.Policies == nil && docs.Roles == nil && docs.Tags == nil && docs.UserStore == nil {
		if !r.store.Ready() {
			return policystore.ErrNotReady
		}
		return nil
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
			docs.Policies = full.RawJSON
			needTags, selectErr := base.NeedsAdminTags(docs.Policies)
			if selectErr != nil {
				return selectErr
			}
			if !needTags {
				docs.Tags, replaceTags = nil, false
			} else if !replaceTags && docs.Tags == nil {
				if err := r.fetchTags(ctx, base, docs.Policies, &docs.Tags); err != nil {
					return err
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
	if docs.Tags != nil {
		r.activated.Tags = now
	}
	if docs.UserStore != nil {
		r.activated.UserStore = now
	}
	return nil
}

func (r *Refresher) fetchTags(ctx context.Context, base policystore.View, policies []byte, out *[]byte) error {
	need, err := base.NeedsAdminTags(policies)
	if err != nil || !need {
		return err
	}
	tags := r.client.Tags
	version, activation := base.Versions().Tags, r.activated.Tags
	if !base.UsesAdminTags() {
		version, activation = -1, 0
	} else if r.deltas.Tags {
		tags = r.client.TagChanges
	}
	return fetch(tags, ctx, version, activation, out)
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
