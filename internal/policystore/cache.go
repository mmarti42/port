package policystore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type cachedDocuments struct {
	Policies               json.RawMessage            `json:"policies,omitempty"`
	Roles                  json.RawMessage            `json:"roles,omitempty"`
	Tags                   json.RawMessage            `json:"tags,omitempty"`
	UserStore              json.RawMessage            `json:"userStore,omitempty"`
	MultiUserStores        map[string]json.RawMessage `json:"multiUserStores"`
	UserStoreOrigin        string                     `json:"userStoreOrigin,omitempty"`
	NormalizationUserStore json.RawMessage            `json:"normalizationUserStore,omitempty"`
	NormalizationSource    string                     `json:"normalizationSource"`
	TagFiles               map[string]json.RawMessage `json:"tagFiles,omitempty"`
	TagsFromAdmin          bool                       `json:"tagsFromAdmin,omitempty"`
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
	if input.UserStore != nil {
		d.UserStore = bytes.Clone(input.UserStore)
	}
	if input.MultiUserStores != nil {
		d.MultiUserStores = cloneUserDocuments(input.MultiUserStores)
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
	return s.installLocked(Documents{Policies: d.Policies, Roles: d.Roles, Tags: d.Tags, UserStore: d.UserStore, MultiUserStores: d.MultiUserStores}, installation{restoring: true, fromAdmin: d.TagsFromAdmin, savedTagFiles: d.TagFiles, savedUserStoreOrigin: d.UserStoreOrigin, savedNormalizationRaw: d.NormalizationUserStore, savedNormalizationKey: d.NormalizationSource})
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
