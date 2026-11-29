package policystore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/mmarti42/port/internal/geolocation"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/tagenricher"
)

const fileTagRetriever = "org.apache.ranger.plugin.contextenricher.RangerFileBasedTagRetriever"

func tagFile(def geolocation.Definition) (string, bool) {
	class := def.Options["tagRetrieverClassName"]
	if def.Enricher != tagEnricherClass || class == nil || *class != fileTagRetriever {
		return "", false
	}
	if value := def.Options["serviceTagsFileName"]; value != nil {
		return *value, true
	}
	return "/testdata/test_servicetags_hive.json", true
}

// NeedsAdminTags selects the tag endpoint from the policy response (including
// a delta header). A 304 retains the last accepted choice. The ordinary
// externally supplied ServiceTags contract applies when no retriever is named.
func (v View) NeedsAdminTags(policies []byte) (bool, error) {
	plan, err := v.TagDownload(policies)
	return plan.Needed, err
}

// TagDownloadPlan describes the next active tag source. The implicit
// materialized snapshot API has no Java retriever or independent tag cache.
type TagDownloadPlan struct {
	Needed        bool // This repository uses the Admin tag endpoint.
	ExplicitAdmin bool // RangerAdminTagRetriever is present and enabled.
	CachedAdmin   bool // A full assignment document from Admin exists, even with no tagVersion.
	NewRetriever  bool // An incoming repository creates a new Java tag refresher.
}

func (v View) TagDownload(policies []byte) (TagDownloadPlan, error) {
	var plan TagDownloadPlan
	if v.disableTagRetriever {
		return plan, nil
	}
	var active enricherDefinitions
	var err error
	if policies == nil {
		if v.state == nil {
			plan.Needed = v.UsesAdminTags()
			return plan, nil
		}
		active, err = documentEnrichers(v.state.policySource, !v.state.suppressImplicitTags, v.disableContextEnrichers)
	} else {
		active, err = v.nextEnrichers(policies)
	}
	if err != nil {
		return plan, err
	}
	plan.CachedAdmin = v.state != nil && v.state.tagsFromAdmin && v.state.tagSource != nil
	hasFile := false
	for _, definitions := range [][]json.RawMessage{active.tag, active.resource} {
		for _, raw := range definitions {
			var def geolocation.Definition
			if err := json.Unmarshal(raw, &def); err != nil {
				return plan, err
			}
			if _, file := tagFile(def); file {
				hasFile = true
			} else if def.Enricher == tagEnricherClass {
				plan.Needed = true
				class := def.Options["tagRetrieverClassName"]
				if class != nil && *class == "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever" {
					plan.ExplicitAdmin = true
				}
			}
		}
	}
	plan.Needed = plan.Needed || active.implicitTags && !hasFile
	if plan.ExplicitAdmin && policies != nil {
		var header struct{ PolicyDeltas json.RawMessage }
		if err := json.Unmarshal(policies, &header); err != nil {
			return plan, err
		}
		plan.NewRetriever = true
		if v.state != nil && len(header.PolicyDeltas) != 0 && string(header.PolicyDeltas) != "null" {
			previous, err := v.TagDownload(nil)
			if err != nil {
				return plan, err
			}
			plan.NewRetriever = !previous.ExplicitAdmin
		}
	}
	return plan, nil
}

func (v View) UsesAdminTags() bool {
	return !v.disableTagRetriever && (v.state == nil || v.state.usesAdminTags)
}

// A disabled retriever still leaves an active RangerTagEnricher. An explicit
// local ServiceTags packet has the same role as RangerTagEnricher.setServiceTags.
func (g *generation) materializedTagStage() tagStage {
	if g.tagsFromAdmin || g.tagSource == nil {
		return tagStage{}
	}
	g.localTagVersion = g.tagSource.TagVersion
	return tagStage{g.enricher}
}

// RangerFileBasedTagRetriever checks a regular local file before the Java
// classpath. An optional mounted resource directory serves the same purpose.
func readTagFile(path, resourceDir string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fs.ErrNotExist
	}
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
		return os.ReadFile(path)
	}
	name := strings.TrimPrefix(filepath.ToSlash(path), "/")
	if resourceDir == "" || !fs.ValidPath(name) {
		return nil, fs.ErrNotExist
	}
	root, err := os.OpenRoot(resourceDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := fs.Stat(root.FS(), name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fs.ErrNotExist
	}
	return fs.ReadFile(root.FS(), name)
}

type tagFileLoad struct {
	saved             map[string]json.RawMessage
	reload, restoring bool
}

// In Ranger 2.9.0 init() only attempts to parse tagFileCount when the
// option is empty, so retrieveTags returns a document on its first poll only.
// New full repositories reinitialize it; membership/tag-only refreshes and
// shared delta repositories keep the same immutable bytes.
func (g *generation) fileTagStage(path string, resources model.ServiceDef, files tagFileLoad) (tagStage, error) {
	g.localTagVersion = nil
	raw, known := files.saved[path]
	if bytes.Equal(raw, []byte("null")) {
		raw = nil
	}
	previousRaw := raw
	if files.reload || !known {
		data, err := readTagFile(path, g.options.TagResourceDir)
		if err == nil {
			raw = data
		} else if !errors.Is(err, fs.ErrNotExist) && len(raw) == 0 {
			return tagStage{}, fmt.Errorf("tag file %q: %w", path, err)
		}
	}
	g.fileTags[path] = raw
	if raw == nil {
		// An explicitly materialized offline snapshot can provide classpath
		// resources. An Admin tag response belongs only to an Admin retriever.
		return g.materializedTagStage(), nil
	}
	// The Java file retriever passes the file straight to RangerTagEnricher;
	// its serviceName is informational (upstream fixtures exercise this).
	enricher, version, err := g.compileTagFile(raw, resources)
	if err != nil && files.restoring && previousRaw != nil && !bytes.Equal(raw, previousRaw) {
		enricher, version, err = g.compileTagFile(previousRaw, resources)
		g.fileTags[path] = previousRaw
	}
	if err != nil {
		return tagStage{}, fmt.Errorf("tag file %q: %w", path, err)
	}
	g.localTagVersion = version
	return tagStage{enricher}, nil
}

func (g *generation) compileTagFile(raw []byte, resources model.ServiceDef) (*tagenricher.Enricher, *int64, error) {
	doc, err := model.ParseServiceTags(raw)
	if err != nil {
		return nil, nil, err
	}
	enricher, err := tagenricher.NewWithStringDedup(resources, doc, !g.options.DisableUserStoreStringDedup)
	return enricher, doc.TagVersion, err
}
