package policystore

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mmarti42/port/internal/geolocation"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/requestprocessor"
	"github.com/mmarti42/port/internal/snapshot"
	"github.com/mmarti42/port/internal/tagenricher"
)

const tagEnricherClass = "org.apache.ranger.plugin.contextenricher.RangerTagEnricher"
const userEnricherClass = "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher"
const multiUserRetriever = "org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever"

// Snapshot-backed tag/user retrievers never execute Java classes or follow
// URLs from service definitions. Admin and local sources supply their accepted
// full documents through the same Store installation boundary.
func consumeSnapshotEnrichers(definitions []json.RawMessage) ([]json.RawMessage, error) {
	var remaining []json.RawMessage
	for _, raw := range definitions {
		var def geolocation.Definition
		if err := json.Unmarshal(raw, &def); err != nil {
			return nil, err
		}
		switch def.Enricher {
		case geolocation.ProviderClass:
		case tagEnricherClass, userEnricherClass:
			if err := validateRetriever(def); err != nil {
				return nil, err
			}
		default:
			remaining = append(remaining, raw)
		}
	}
	return remaining, nil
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
	var definitions []json.RawMessage
	if doc.TagPolicies != nil {
		definitions = append(definitions, doc.TagPolicies.ServiceDef.ContextEnrichers...)
	}
	definitions = append(definitions, doc.ServiceDef.ContextEnrichers...)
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
	hasTags := false
	state.fileTags = make(map[string]json.RawMessage)
	for _, raw := range definitions {
		var def geolocation.Definition
		if err := json.Unmarshal(raw, &def); err != nil {
			return nil, err
		}
		if def.Enricher == tagEnricherClass || def.Enricher == userEnricherClass {
			if err := validateRetriever(def); err != nil {
				return nil, err
			}
		}
		switch def.Enricher {
		case geolocation.ProviderClass:
			stages = append(stages, geoStages[geoIndex])
			geoIndex++
		case tagEnricherClass:
			stage := tagStage{state.enricher}
			if path, file := tagFile(def); file {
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
			if retriever := def.Options["userStoreRetrieverClassName"]; retriever != nil && *retriever == multiUserRetriever && state.options.UserStoreFromAdmin {
				return nil, fmt.Errorf("context enricher %q: ordinary Ranger Admin user store cannot replace a merged multi-source user store; supply -userstore-source-file merged.json", def.Name)
			}
			if retriever := def.Options["userStoreRetrieverClassName"]; retriever != nil && *retriever == multiUserRetriever && state.userSource == nil {
				return nil, fmt.Errorf("context enricher %q: multi-source retriever requires a materialized merged user store; supply -userstore merged.json (Java URL/role retrievers are not executed)", def.Name)
			}
		}
	}
	state.usesAdminTags = state.usesAdminTags || !hasTags
	// Existing offline snapshots may supply ServiceTags directly without a Java
	// retriever definition. Keep that explicit installation API working.
	if !hasTags && state.enricher != nil {
		stages = append([]requestprocessor.ContextEnricher{tagStage{state.enricher}}, stages...)
	}
	return stages, nil
}

type tagStage struct{ enricher *tagenricher.Enricher }

func (stage tagStage) EnrichContext(request *model.AccessRequest) error {
	if stage.enricher == nil {
		request.Tags = nil
		return nil
	}
	tags, err := stage.enricher.Enrich(*request)
	if err != nil {
		return err
	}
	request.Tags = tags
	return nil
}
