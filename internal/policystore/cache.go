package policystore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"

	"github.com/mmarti42/port/internal/model"
)

type cachedDocuments struct {
	Policies                json.RawMessage            `json:"policies,omitempty"`
	Roles                   json.RawMessage            `json:"roles,omitempty"`
	Tags                    json.RawMessage            `json:"tags,omitempty"`
	UserStore               json.RawMessage            `json:"userStore,omitempty"`
	MultiUserStores         map[string]json.RawMessage `json:"multiUserStores"`
	UserStoreOrigin         string                     `json:"userStoreOrigin,omitempty"`
	PublishedUserStores     bool                       `json:"publishedUserStores,omitempty"`
	MultiCacheOrder         map[string]bool            `json:"retrievedSourceOrder,omitempty"`
	NormalizationCacheOrder *bool                      `json:"retrievedNormalizationOrder,omitempty"`
	UserStoreDigest         []byte                     `json:"userStoreDigest,omitempty"`
	NormalizationUserStore  json.RawMessage            `json:"normalizationUserStore,omitempty"`
	NormalizationSource     string                     `json:"normalizationSource"`
	TagFiles                map[string]json.RawMessage `json:"tagFiles,omitempty"`
	TagsFromAdmin           bool                       `json:"tagsFromAdmin,omitempty"`
	OpaqueAdminReferences   bool                       `json:"opaqueAdminReferences,omitempty"`
}
type cacheFile struct {
	Format    int             `json:"format"`
	Service   string          `json:"service"`
	Documents cachedDocuments `json:"documents"`
}

func (d *cachedDocuments) merge(input Documents) {
	if input.Policies != nil {
		d.Policies = bytes.Clone(input.Policies)
	}
	if input.Roles != nil {
		d.Roles = bytes.Clone(input.Roles)
	}
	if input.Tags != nil {
		d.Tags = bytes.Clone(input.Tags)
	}
}

// RestoreCache recompiles a previously accepted generation, including all four
// component versions. A missing file or a service-deletion marker is a cold start.
func (s *Store) RestoreCache() error {
	s.writer.Lock()
	defer s.writer.Unlock()
	if s.Ready() {
		return errors.New("restore requires an empty store")
	}
	if s.options.CacheFile == "" {
		return nil
	}
	raw, err := os.ReadFile(s.options.CacheFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var cache cacheFile
	if err = json.Unmarshal(raw, &cache); err != nil {
		return fmt.Errorf("decode policy cache: %w", err)
	}
	if cache.Format != 1 || cache.Service != s.service {
		return errors.New("policy cache format or service does not match")
	}
	d := cache.Documents
	if d.Policies == nil && d.Roles == nil && d.Tags == nil && d.UserStore == nil {
		return nil
	}
	return s.installLocked(Documents{Policies: d.Policies, Roles: d.Roles, Tags: d.Tags, UserStore: d.UserStore, MultiUserStores: d.MultiUserStores}, installation{restoring: true, fromAdmin: d.TagsFromAdmin, savedTagFiles: d.TagFiles, savedUserStoreOrigin: d.UserStoreOrigin, publishedUserStores: d.PublishedUserStores, savedUserStoreDigest: d.UserStoreDigest, savedNormalizationRaw: d.NormalizationUserStore, savedNormalizationKey: d.NormalizationSource, savedOpaqueAdminReferences: d.OpaqueAdminReferences, savedMultiCacheOrder: d.MultiCacheOrder, savedNormalizationCacheOrder: d.NormalizationCacheOrder})
}

// RangerUserStoreRefresher supplies transient publications to its receiver
// but skips writing them to disk. A restore can read an existing cache with
// such a document, including caches saved by an earlier Go PDP.
func transientUserStore(users *model.RangerUserStore) bool {
	return users != nil && (users.UserStoreVersion == nil || *users.UserStoreVersion == -1)
}

// Cache the collection order already published by setRangerUserStore.
func (g *generation) cacheUserStores(previous *generation, restoring bool) error {
	var err error
	d := &g.cached
	d.PublishedUserStores = true
	d.MultiCacheOrder = g.multiCacheOrder
	d.NormalizationCacheOrder = g.normalizationCacheOrder
	if (previous == nil || g.adminUserSource != previous.adminUserSource) && (restoring || !transientUserStore(g.adminUserSource)) {
		d.OpaqueAdminReferences = g.userStoreFromAdmin && g.opaqueAdminReferences
		d.UserStoreOrigin = "packet"
		if g.userStoreFromAdmin {
			d.UserStoreOrigin = "admin"
		} else if g.manualUserStore {
			d.UserStoreOrigin = "materialized"
		}
		d.UserStore, d.UserStoreDigest = nil, nil
		if g.adminUserSource != nil {
			d.UserStore, err = g.adminUserSource.CacheJSON()
			if err != nil {
				return err
			}
			d.UserStoreDigest = bytes.Clone(g.userStoreDigest[:])
		}
	}
	fromMulti := g.normalizationKey != "" && g.normalizationKey != "materialized"
	if (previous == nil || g.userSource != previous.userSource) && (restoring || fromMulti || !transientUserStore(g.userSource)) {
		d.NormalizationSource = g.normalizationKey
		d.NormalizationUserStore = nil
		if g.userSource == g.adminUserSource {
			d.NormalizationUserStore = d.UserStore
		} else if g.userSource != nil {
			d.NormalizationUserStore, err = g.userSource.CacheJSON()
			if err != nil {
				return err
			}
		}
	}
	if previous != nil && maps.Equal(g.multiUserSources, previous.multiUserSources) {
		return nil
	}
	d.MultiUserStores = nil
	if g.multiUserStores != nil {
		d.MultiUserStores = make(map[string]json.RawMessage, len(g.multiUserSources))
	}
	for key, users := range g.multiUserSources {
		if users == nil {
			d.MultiUserStores[key] = json.RawMessage("null")
			continue
		}
		d.MultiUserStores[key], err = users.CacheJSON()
		if err != nil {
			return err
		}
	}
	return nil
}

func (d cachedDocuments) userStoresChanged(input Documents, install installation) bool {
	return !bytes.Equal(d.UserStore, input.UserStore) || !bytes.Equal(d.NormalizationUserStore, install.savedNormalizationRaw) ||
		!maps.EqualFunc(d.MultiUserStores, input.MultiUserStores, func(a, b json.RawMessage) bool { return bytes.Equal(a, b) })
}

func saveCache(path, service string, docs cachedDocuments) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".ranger-pdp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(cacheFile{1, service, docs}); err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(parent.Sync(), parent.Close())
}
