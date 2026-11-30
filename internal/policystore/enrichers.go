package policystore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mmarti42/port/internal/geolocation"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyevaluator"
	"github.com/mmarti42/port/internal/requestprocessor"
	"github.com/mmarti42/port/internal/snapshot"
	"github.com/mmarti42/port/internal/tagenricher"
)

const tagEnricherClass = "org.apache.ranger.plugin.contextenricher.RangerTagEnricher"
const userEnricherClass = "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher"
const multiUserRetriever = "org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever"

type enricherDefinitions struct {
	fullRepository bool
	resource, tag  []json.RawMessage
	implicitTags   bool
}

// Ranger checks IsEnabled on each declaration before constructing its class.
// An explicitly disabled declaration cannot fall back to the offline source.
func selectEnrichers(resource, tag []json.RawMessage, implicitTags, disabled bool) (enricherDefinitions, error) {
	var result enricherDefinitions
	if disabled {
		return result, nil
	}
	result.implicitTags = implicitTags
	for i, source := range [][]json.RawMessage{resource, tag} {
		var active []json.RawMessage
		for _, raw := range source {
			if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				continue
			}
			var def geolocation.Definition
			if err := json.Unmarshal(raw, &def); err != nil {
				return result, err
			}
			if value := def.Options["IsEnabled"]; value != nil && strings.EqualFold(*value, "false") {
				switch def.Enricher {
				case tagEnricherClass:
					result.implicitTags = false
				}
				continue
			}
			active = append(active, raw)
		}
		if i == 0 {
			result.resource = active
		} else {
			result.tag = active
		}
	}
	return result, nil
}

func documentEnrichers(doc *snapshot.ServicePolicies, implicitTags, disabled bool) (enricherDefinitions, error) {
	var tag []json.RawMessage
	if doc.TagPolicies != nil {
		tag = doc.TagPolicies.ServiceDef.ContextEnrichers
	}
	return selectEnrichers(doc.ServiceDef.ContextEnrichers, tag, implicitTags, disabled)
}

// Snapshot-backed tag/user retrievers never execute Java classes or follow
// URLs from service definitions. Admin and local sources supply their accepted
// full documents through the same Store installation boundary.
func consumeSnapshotEnrichers(definitions []json.RawMessage, options Options) ([]json.RawMessage, error) {
	active, err := selectEnrichers(definitions, nil, true, options.DisableContextEnrichers)
	if err != nil {
		return nil, err
	}
	var remaining []json.RawMessage
	for _, raw := range active.resource {
		var def geolocation.Definition
		if err := json.Unmarshal(raw, &def); err != nil {
			return nil, err
		}
		switch def.Enricher {
		case geolocation.ProviderClass:
		case tagEnricherClass, userEnricherClass:
			if err := options.validateRetriever(def); err != nil {
				return nil, err
			}
		default:
			remaining = append(remaining, raw)
		}
	}
	return remaining, nil
}
func (opts Options) validateRetriever(def geolocation.Definition) error {
	if def.Enricher == tagEnricherClass && opts.DisableTagRetriever || def.Enricher == userEnricherClass && opts.DisableUserStoreRetriever {
		return nil
	}
	return validateRetriever(def)
}
func validateRetriever(def geolocation.Definition) error {
	key := "tagRetrieverClassName"
	allowed := []string{fileTagRetriever, "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever"}
	if def.Enricher == userEnricherClass {
		key = "userStoreRetrieverClassName"
		allowed = []string{"org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever", multiUserRetriever}
	}
	if value := def.Options[key]; value != nil && strings.TrimSpace(*value) != "" {
		for _, name := range allowed {
			if *value == name {
				return nil
			}
		}
		return fmt.Errorf("context enricher %q: unsupported %s %q; supply a supported materialized snapshot", def.Name, key, *value)
	}
	return nil
}

func compileContextEnrichers(doc *snapshot.ServicePolicies, state, previous *generation, files tagFileLoad) ([]requestprocessor.ContextEnricher, error) {
	active, err := documentEnrichers(doc, !state.suppressImplicitTags, state.options.DisableContextEnrichers)
	if err != nil {
		return nil, err
	}
	definitions := append(active.tag, active.resource...)
	var cached *geolocation.Providers
	if previous != nil {
		cached = previous.geolocation
	}
	locations, err := geolocation.New(definitions, cached)
	if err != nil {
		return nil, err
	}
	state.geolocation = locations
	geoStages := locations.Enrichers()
	geoIndex := 0
	var stages []requestprocessor.ContextEnricher
	userSources, err := active.userStoreSources(state.options.DisableUserStoreRetriever)
	if err != nil {
		return nil, err
	}
	userIndex := 0
	hasTags := false
	state.fileTags = make(map[string]json.RawMessage)
	for _, raw := range definitions {
		var def geolocation.Definition
		if err := json.Unmarshal(raw, &def); err != nil {
			return nil, err
		}
		if def.Enricher == tagEnricherClass || def.Enricher == userEnricherClass {
			if err := state.options.validateRetriever(def); err != nil {
				return nil, err
			}
		}
		switch def.Enricher {
		case geolocation.ProviderClass:
			stages = append(stages, geoStages[geoIndex])
			geoIndex++
		case tagEnricherClass:
			stage := tagStage{state.enricher}
			if state.options.DisableTagRetriever {
				stage = state.materializedTagStage()
			} else if path, file := tagFile(def); file {
				stage, err = state.fileTagStage(path, doc.ServiceDef.ServiceDef, files)
				if err != nil {
					return nil, err
				}
			} else {
				state.usesAdminTags = true
			}
			stages = append(stages, stage)
			hasTags = true
		case userEnricherClass:
			users, _, err := state.userStoreForSource(userSources[userIndex])
			if err != nil {
				return nil, err
			}
			stages = append(stages, userStoreStage{users})
			userIndex++
		}
	}
	implicitTags := !hasTags && active.implicitTags
	state.usesAdminTags = state.usesAdminTags || (implicitTags && !state.options.DisableTagRetriever)
	// Existing offline snapshots may supply ServiceTags directly without a Java
	// retriever definition. Keep that explicit installation API working.
	if implicitTags && state.enricher != nil {
		stage := tagStage{state.enricher}
		if state.options.DisableTagRetriever {
			stage = state.materializedTagStage()
		}
		stages = append([]requestprocessor.ContextEnricher{stage}, stages...)
	}
	// Only an active declaration publishes USERSTORE. The normalization store
	// can remain available from a previous publication after a full replacement.
	stages = append([]requestprocessor.ContextEnricher{userStoreStage{}}, stages...)
	return stages, nil
}

type tagStage struct{ enricher *tagenricher.Enricher }

func (stage tagStage) EnrichContext(request *model.AccessRequest) error {
	if stage.enricher == nil {
		request.Tags = nil
		return nil
	}
	tags, err := stage.enricher.Enrich(*request)
	if errors.Is(err, policyevaluator.ErrJavaScriptDisabled) {
		request.DisabledServiceScript = true
	} else if err != nil {
		return err
	}
	request.Tags = tags
	return nil
}
