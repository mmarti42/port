package refresher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/policystore"
)

type NamedFileConfig struct {
	Directory, Service, AppType  string
	Embedded                     bool
	Policies, Roles, Tags, Users string
}

type namedFiles struct {
	NamedFileConfig
	files [4]snapshotFile
}

type snapshotFile struct {
	override, suffix, versionKey string
	cached                       []byte
	modified                     int64
	version                      *int64
	applied                      *int64
}

func NewNamedFiles(store *policystore.Store, resourceDir string, cfg NamedFileConfig) *Refresher {
	r := NewLocal(store, resourceDir)
	if cfg.AppType == "" {
		cfg.AppType = "greenplum" // RangerPluginConfig uses serviceType for an empty appId.
	}
	r.namedFiles = &namedFiles{NamedFileConfig: cfg, files: [4]snapshotFile{
		{override: cfg.Policies, suffix: ".json", versionKey: "policyVersion"},
		{override: cfg.Roles, suffix: "_roles.json", versionKey: "roleVersion"},
		{override: cfg.Tags, suffix: "_tag.json", versionKey: "tagVersion"},
		{override: cfg.Users, suffix: "_userstore.json", versionKey: "userStoreVersion"},
	}}
	return r
}

func (s *namedFiles) open(f snapshotFile) (*os.File, error) {
	if f.override != "" {
		return os.Open(f.override)
	}
	plain := filepath.Join(s.Directory, s.Service+f.suffix)
	file, err := os.Open(plain)
	if err == nil || strings.TrimSpace(s.AppType) == "" {
		return file, err
	}
	file, other := os.Open(filepath.Join(s.Directory, s.AppType+"_"+s.Service+f.suffix))
	if other != nil {
		return nil, errors.Join(err, other)
	}
	return file, nil
}

func (s *namedFiles) load(f *snapshotFile) error {
	if f.cached != nil && s.Embedded {
		return nil
	}
	file, err := s.open(*f)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	modified := info.ModTime().UnixMilli()
	if f.cached != nil && f.modified == modified {
		return nil
	}
	raw, err := io.ReadAll(file)
	if err != nil {
		return err
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		f.cached, f.version = nil, nil
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	var version *int64
	if value, ok := fields[f.versionKey]; ok {
		if err := json.Unmarshal(value, &version); err != nil {
			return fmt.Errorf("%s: %w", f.versionKey, err)
		}
	}
	f.cached, f.modified, f.version = raw, modified, version
	return nil
}

func (s *namedFiles) updated(f *snapshotFile, lastKnown *int64) ([]byte, error) {
	if err := s.load(f); err != nil {
		return nil, err
	}
	if lastKnown != nil && *lastKnown != -1 && f.version != nil && *lastKnown == *f.version {
		return nil, nil
	}
	return f.cached, nil
}

func (r *Refresher) refreshNamedFiles(ctx context.Context, base policystore.View) error {
	source := r.namedFiles
	// Commit mtimes and versions only after the corresponding generation is accepted.
	next := source.files
	docs := policystore.Documents{NamedFileSource: true}
	var diagnostics error
	for i, dst := range []*[]byte{&docs.Policies, &docs.Roles, &docs.Tags, &docs.UserStore} {
		f := &next[i]
		known := f.applied
		if i == 2 && f.override == "" {
			plan, err := base.TagDownload(docs.Policies)
			if err != nil {
				return err
			}
			if !plan.Needed {
				f.applied = nil
				continue
			}
			if plan.NewRetriever {
				known = nil
			}
		}
		if i == 3 && f.override == "" {
			retrievers, err := base.UserStoreSources(docs.Policies)
			if err != nil {
				return err
			}
			if !slices.ContainsFunc(retrievers, func(s policystore.UserStoreSource) bool { return s.Key == "" && !s.MaterializedOnly }) {
				f.applied = nil
				continue
			}
			if docs.Policies != nil {
				known = nil
			}
		}
		raw, err := source.updated(f, known)
		if err != nil {
			err = fmt.Errorf("local policy source %s: %w", next[i].suffix, err)
			if i == 0 || next[i].override != "" {
				return err
			}
			diagnostics = errors.Join(diagnostics, err)
			continue
		}
		*dst = raw
		if raw != nil {
			next[i].applied = next[i].version
		}
	}
	if source.Users == "" {
		diagnostic, fatal := r.fetchUsers(ctx, base, &docs, nil)
		diagnostics = errors.Join(diagnostics, diagnostic)
		if fatal != nil {
			return errors.Join(diagnostics, fatal)
		}
	}
	docs.MaterializedUserStore = source.Users != "" && docs.UserStore != nil
	if docs.Policies != nil || docs.Roles != nil || docs.Tags != nil || docs.UserStore != nil || docs.MultiUserStores != nil {
		if err := r.store.InstallLocalIfCurrent(base, docs); err != nil {
			return errors.Join(diagnostics, err)
		}
	}
	source.files = next
	if !r.store.Ready() {
		return errors.Join(diagnostics, policystore.ErrNotReady)
	}
	return diagnostics
}
