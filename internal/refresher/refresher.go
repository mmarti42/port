// Package refresher installs complete Ranger downloads as a single policy-store generation.
package refresher

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/policystore"
)

// Refresher serializes refresh attempts. The store continues serving its last
// accepted generation while independent Admin endpoints are being queried.
type Refresher struct {
	client    *adminclient.Client
	store     *policystore.Store
	mu        sync.Mutex
	activated policystore.Versions
}

func New(client *adminclient.Client, store *policystore.Store) *Refresher {
	return &Refresher{client: client, store: store}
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
	versions := r.store.Versions()
	var docs policystore.Documents
	var errs [4]error
	var wg sync.WaitGroup
	wg.Go(func() {
		errs[0] = fetch(r.client.Policies, ctx, versions.Policies, r.activated.Policies, &docs.Policies)
	})
	wg.Go(func() { errs[1] = fetch(r.client.Roles, ctx, versions.Roles, r.activated.Roles, &docs.Roles) })
	wg.Go(func() { errs[2] = fetch(r.client.Tags, ctx, versions.Tags, r.activated.Tags, &docs.Tags) })
	wg.Go(func() {
		errs[3] = fetch(r.client.UserStore, ctx, versions.UserStore, r.activated.UserStore, &docs.UserStore)
	})
	wg.Wait()
	if errors.Is(errs[0], adminclient.ErrServiceNotFound) {
		errs[0] = errors.Join(errs[0], r.store.Uninstall())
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
	if err := r.store.InstallDocuments(docs); err != nil {
		return err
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
