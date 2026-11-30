package policystore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mmarti42/port/internal/geolocation"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/snapshot"
)

// UserStoreSource identifies one declared retriever. An empty Key normally
// selects the Admin document; MaterializedOnly selects an explicitly supplied
// snapshot instead. Multi-source keys include declaration position, options and their
// original JSON iteration order. Returned maps/slices belong to the caller.
type UserStoreSource struct {
	// NewRepository starts its Admin retriever at version -1 even when a
	// previous full repository published a user store with the same version.
	NewRepository    bool
	MaterializedOnly bool
	Key              string
	Options          map[string]*string
	OptionOrder      []string
}

func (v View) UserStoreSources(policies []byte) ([]UserStoreSource, error) {
	if policies == nil {
		if v.state == nil {
			return nil, nil
		}
		return v.state.userStoreSources(v.state.policySource)
	}
	active, err := v.nextEnrichers(policies)
	if err != nil {
		return nil, err
	}
	return active.userStoreSources(v.disableUserStoreRetriever)
}
func (g *generation) userStoreSources(doc *snapshot.ServicePolicies) ([]UserStoreSource, error) {
	active, err := documentEnrichers(doc, !g.suppressImplicitTags, g.options.DisableContextEnrichers)
	if err != nil {
		return nil, err
	}
	return active.userStoreSources(g.options.DisableUserStoreRetriever)
}
func (d enricherDefinitions) userStoreSources(disableRetriever bool) ([]UserStoreSource, error) {
	var result []UserStoreSource
	for scope, definitions := range [][]json.RawMessage{d.tag, d.resource} {
		for ordinal, raw := range definitions {
			var def geolocation.Definition
			if err := json.Unmarshal(raw, &def); err != nil {
				return nil, err
			}
			if def.Enricher != userEnricherClass {
				continue
			}
			if disableRetriever {
				result = append(result, UserStoreSource{MaterializedOnly: true})
				continue
			}
			if err := validateRetriever(def); err != nil {
				return nil, err
			}
			order, err := optionOrder(raw)
			if err != nil {
				return nil, err
			}
			source := UserStoreSource{Options: cloneUserOptions(def.Options), OptionOrder: order}
			if retriever := def.Options["userStoreRetrieverClassName"]; retriever != nil && *retriever == multiUserRetriever {
				identity := struct {
					Scope, Ordinal int
					Name           string
					Options        map[string]*string
					Order          []string
				}{scope, ordinal, def.Name, source.Options, order}
				encoded, err := json.Marshal(identity)
				if err != nil {
					return nil, err
				}
				digest := sha256.Sum256(encoded)
				source.Key = "multi-userstore:" + hex.EncodeToString(digest[:])
			} else {
				source.NewRepository = d.fullRepository
			}
			result = append(result, source)
		}
	}
	return result, nil
}
func cloneUserOptions(options map[string]*string) map[string]*string {
	if options == nil {
		return nil
	}
	result := make(map[string]*string, len(options))
	for key, value := range options {
		if value != nil {
			copy := *value
			result[key] = &copy
		} else {
			result[key] = nil
		}
	}
	return result
}
func optionOrder(raw json.RawMessage) ([]string, error) {
	var def struct {
		Options json.RawMessage `json:"enricherOptions"`
	}
	if err := json.Unmarshal(raw, &def); err != nil {
		return nil, err
	}
	if len(def.Options) == 0 || bytes.Equal(bytes.TrimSpace(def.Options), []byte("null")) {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(def.Options))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if token != json.Delim('{') {
		return nil, errors.New("enricherOptions must be an object")
	}
	var result []string
	seen := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := token.(string)
		if !ok {
			return nil, errors.New("invalid enricher option key")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		if old, exists := seen[key]; exists {
			if !bytes.Equal(bytes.TrimSpace(old), []byte("null")) {
				return nil, fmt.Errorf("duplicate enricher option %q", key)
			}
		} else {
			result = append(result, key)
		}
		seen[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	return result, nil
}

func (v View) AdminUserStoreVersion() int64 {
	if !v.HasActiveAdminUserStore() || v.state.adminUserSource.UserStoreVersion == nil {
		return -1
	}
	return *v.state.adminUserSource.UserStoreVersion
}

func (v View) HasActiveAdminUserStore() bool {
	return v.state != nil && v.state.usesAdminUserStore && v.state.userStoreFromAdmin && v.state.adminUserSource != nil
}

// RestoreAdminUserStore supplies this service's last durable Admin publication
// during retriever initialization. Legacy caches retain unknown reference identity.
func (v View) RestoreAdminUserStore(docs *Documents) bool {
	if v.state == nil || v.state.cached.UserStoreOrigin != "admin" || len(v.state.cached.UserStore) == 0 {
		return false
	}
	docs.UserStore = bytes.Clone(v.state.cached.UserStore)
	docs.opaqueAdminCache = v.state.cached.OpaqueAdminReferences
	return true
}
func (v View) MultiUserDocument(key string) json.RawMessage {
	if v.state == nil {
		return nil
	}
	raw := v.state.multiUserStores[key]
	if emptyUserDocument(raw) {
		return nil
	}
	return bytes.Clone(raw)
}
func (v View) RolesDocument() *model.RangerRoles {
	if v.state == nil || v.state.rolesSource == nil {
		return nil
	}
	data, err := json.Marshal(v.state.rolesSource)
	if err != nil {
		return nil
	}
	var result model.RangerRoles
	if err = json.Unmarshal(data, &result); err != nil {
		return nil
	}
	return &result
}
func emptyUserDocument(raw []byte) bool {
	return len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

type retrievedPublication struct {
	digest [sha256.Size]byte
	users  *model.RangerUserStore
}

// RetrievedUser keeps the stock retriever's typed result alongside the raw
// packet used for versioning/cache. Neither marker can be supplied in JSON.
func (d *Documents) RetrievedUser(key string, store *model.RangerUserStore) ([]byte, error) {
	if !store.HasRetrievedReferences() {
		return nil, errors.New("retrieved user store is missing its source evidence")
	}
	data, err := json.Marshal(store)
	if err != nil {
		return nil, err
	}
	if d.retrievedUsers == nil {
		d.retrievedUsers = make(map[string]retrievedPublication)
	}
	d.retrievedUsers[key] = retrievedPublication{digest: sha256.Sum256(data), users: store}
	return data, nil
}

func (d *Documents) RetainRetrievedUser(key string) {
	if d.retainedUsers == nil {
		d.retainedUsers = make(map[string]bool)
	}
	d.retainedUsers[key] = true
}
func cloneUserDocuments(documents map[string]json.RawMessage) map[string]json.RawMessage {
	if documents == nil {
		return nil
	}
	result := make(map[string]json.RawMessage, len(documents))
	for key, raw := range documents {
		if emptyUserDocument(raw) {
			result[key] = json.RawMessage("null")
		} else {
			result[key] = bytes.Clone(raw)
		}
	}
	return result
}

func (g *generation) installUserStores(doc *snapshot.ServicePolicies, previous *generation, input Documents, install installation) error {
	if previous != nil {
		g.adminUserSource, g.adminUserRaw = previous.adminUserSource, previous.adminUserRaw
		g.opaqueAdminReferences = previous.opaqueAdminReferences
		g.userStoreFromAdmin, g.manualUserStore = previous.userStoreFromAdmin, previous.manualUserStore
		g.multiUserStores = previous.multiUserStores
		g.userSource, g.normalizationRaw, g.normalizationKey = previous.userSource, previous.normalizationRaw, previous.normalizationKey
		g.normalizationCacheOrder = previous.normalizationCacheOrder
	}
	if input.MultiUserStores != nil {
		g.multiUserStores = cloneUserDocuments(input.MultiUserStores)
		if g.manualUserStore && input.UserStore == nil {
			g.adminUserSource = nil
			g.adminUserRaw = nil
			g.userStoreDigest = [sha256.Size]byte{}
		}
		g.manualUserStore = false
	}
	if input.UserStore != nil {
		users, err := model.ParseRangerUserStore(input.UserStore)
		if err != nil {
			return err
		}
		fromAdmin := install.fromAdmin || g.options.UserStoreFromAdmin || input.MultiUserStores != nil
		manual := !fromAdmin && input.MultiUserStores == nil
		if input.NamedFileSource {
			// The provider decodes a Gson packet independently of MultiSource.
			fromAdmin, manual = false, false
		}
		if input.MaterializedUserStore {
			fromAdmin, manual = false, true
		}
		if install.restoring {
			switch install.savedUserStoreOrigin {
			case "admin":
				fromAdmin, manual = true, false
			case "packet":
				fromAdmin, manual = false, false
			case "materialized":
				fromAdmin, manual = false, true
			}
		}
		if !input.NamedFileSource && !transientUserStore(users) && previous != nil && previous.adminUserSource != nil && previous.manualUserStore == manual && previous.userStoreFromAdmin == fromAdmin && (manual || previous.usesAdminUserStore) {
			if err := checkVersion("user store", users.UserStoreVersion, previous.adminUserSource.UserStoreVersion); err != nil {
				return err
			}
		}
		reader := userStoreJSONReader(!fromAdmin)
		if input.opaqueAdminCache || install.savedOpaqueAdminReferences {
			reader = model.UserStoreOpaque
		}
		g.opaqueAdminReferences = fromAdmin && (reader == model.UserStoreOpaque || install.restoring && !install.publishedUserStores)
		g.adminUserSource, g.adminUserRaw = g.prepareUserStore(users, reader, install), bytes.Clone(input.UserStore)
		g.userStoreFromAdmin, g.manualUserStore = fromAdmin, manual
		g.userStoreDigest = sha256.Sum256(input.UserStore)
		if len(install.savedUserStoreDigest) == sha256.Size {
			copy(g.userStoreDigest[:], install.savedUserStoreDigest)
		}
	}
	g.multiUserSources = make(map[string]*model.RangerUserStore, len(g.multiUserStores))
	g.multiCacheOrder = make(map[string]bool)
	for key, raw := range g.multiUserStores {
		if previous != nil && (input.MultiUserStores == nil || input.retainedUsers[key] && bytes.Equal(previous.multiUserStores[key], raw)) {
			g.multiUserSources[key] = previous.multiUserSources[key]
			if order, found := previous.multiCacheOrder[key]; found {
				g.multiCacheOrder[key] = order
			}
			continue
		}
		if key == "" {
			return errors.New("MultiUserStores must not use the empty Admin key")
		}
		if emptyUserDocument(raw) {
			g.multiUserSources[key] = nil
			continue
		}
		users, err := model.ParseRangerUserStore(raw)
		if err != nil {
			return fmt.Errorf("multi user store %q: %w", key, err)
		}
		if previous != nil {
			if old := previous.multiUserSources[key]; old != nil {
				if err := checkVersion("multi user store "+key, users.UserStoreVersion, old.UserStoreVersion); err != nil {
					return err
				}
			}
		}
		reader := model.UserStoreOpaque
		if live, ok := input.retrievedUsers[key]; ok {
			if live.digest != sha256.Sum256(raw) {
				return fmt.Errorf("retrieved user store %q does not match its encoded document", key)
			}
			users, reader = live.users, model.UserStoreRetrieved
			g.multiCacheOrder[key] = users.RetrievedOrderKnown()
		} else if order, found := install.savedMultiCacheOrder[key]; install.restoring && install.publishedUserStores && found {
			reader = multiCacheReader(order)
			g.multiCacheOrder[key] = order
		}
		g.multiUserSources[key] = g.prepareUserStore(users, reader, install)
	}
	sources, err := g.userStoreSources(doc)
	if err != nil {
		return err
	}
	for _, source := range sources {
		if source.Key == "" && !source.MaterializedOnly {
			g.usesAdminUserStore = true
		}
	}
	// Restore the actual last non-null publication, not whichever declaration
	// happens to occur last. The document can outlive a removed retriever.
	if install.restoring && install.savedNormalizationRaw != nil && (!g.options.DisableUserStoreRetriever || install.savedNormalizationKey == "materialized") {
		users, err := model.ParseRangerUserStore(install.savedNormalizationRaw)
		if err != nil {
			return fmt.Errorf("normalization user store cache: %w", err)
		}
		reader := normalizationUserStoreReader(install.savedNormalizationKey)
		g.normalizationCacheOrder = nil
		if order := install.savedNormalizationCacheOrder; install.publishedUserStores && order != nil {
			g.normalizationCacheOrder = order
			reader = multiCacheReader(*order)
		}
		if install.savedNormalizationKey == "" && install.savedOpaqueAdminReferences {
			reader = model.UserStoreOpaque
		}
		g.userSource = g.prepareUserStore(users, reader, install)
		g.normalizationRaw, g.normalizationKey = bytes.Clone(install.savedNormalizationRaw), install.savedNormalizationKey
		for _, source := range sources {
			if _, _, err := g.userStoreForSource(source); err != nil {
				return err
			}
		}
		return nil
	}
	reinitialize := input.Policies != nil && !install.delta
	for _, source := range sources {
		users, raw, err := g.userStoreForSource(source)
		if err != nil {
			return err
		}
		if users == nil {
			continue
		}
		key := source.Key
		changed := reinitialize
		if g.manualUserStore {
			key = "materialized"
			changed = changed || input.UserStore != nil && (previous == nil || !previous.manualUserStore || !bytes.Equal(raw, previous.adminUserRaw))
		} else if source.Key == "" {
			changed = changed || input.UserStore != nil && (previous == nil || previous.manualUserStore ||
				previous.userStoreFromAdmin != g.userStoreFromAdmin || previous.opaqueAdminReferences != g.opaqueAdminReferences ||
				!bytes.Equal(raw, previous.adminUserRaw))
		} else if input.MultiUserStores != nil {
			var old []byte
			if previous != nil {
				old = previous.multiUserStores[source.Key]
			}
			changed = changed || !bytes.Equal(raw, old)
			if !changed && previous != nil {
				order, proved := g.multiCacheOrder[key]
				oldOrder, oldProved := previous.multiCacheOrder[key]
				changed = proved != oldProved || order != oldOrder || users.HasRetrievedReferences() != previous.multiUserSources[key].HasRetrievedReferences()
			}
		}
		if changed {
			g.userSource, g.normalizationRaw, g.normalizationKey = users, bytes.Clone(raw), key
			g.normalizationCacheOrder = nil
			if order, found := g.multiCacheOrder[key]; found {
				g.normalizationCacheOrder = &order
			}
		}
	}
	return nil
}
func (g *generation) userStoreForSource(source UserStoreSource) (*model.RangerUserStore, json.RawMessage, error) {
	if source.MaterializedOnly && !g.manualUserStore {
		return nil, nil, nil
	}
	if source.Key == "" || g.manualUserStore && g.adminUserSource != nil {
		return g.adminUserSource, g.adminUserRaw, nil
	}
	if raw, known := g.multiUserStores[source.Key]; known {
		return g.multiUserSources[source.Key], raw, nil
	}
	return nil, nil, fmt.Errorf("multi-source user store %q requires its own materialized merged document or explicit null in MultiUserStores; ordinary Ranger Admin user store is not that source (offline fallback: -userstore, online: -userstore-source-file)", source.Key)
}

func userStoreJSONReader(embedded bool) model.UserStoreReader {
	if embedded {
		return model.UserStoreGson
	}
	return model.UserStoreJackson
}
func multiCacheReader(ordered bool) model.UserStoreReader {
	if ordered {
		return model.UserStoreJackson
	}
	return model.UserStoreCachedUnordered
}
func normalizationUserStoreReader(key string) model.UserStoreReader {
	switch key {
	case "materialized":
		return model.UserStoreGson
	case "":
		return model.UserStoreJackson
	default:
		return model.UserStoreOpaque
	}
}
func (g *generation) prepareUserStore(users *model.RangerUserStore, reader model.UserStoreReader, install installation) *model.RangerUserStore {
	if install.restoring {
		if !install.publishedUserStores {
			// Older native caches retained input documents; the only supported
			// setting at that time was dedup.strings=true.
			users = users.ForEnricher(reader, true)
			// Their input-only format did not preserve the actual reader/ref
			// history. Keep collection compatibility without claiming aliases.
			reader = model.UserStoreOpaque
		}
		if reader != model.UserStoreOpaque && reader != model.UserStoreCachedUnordered {
			reader = model.UserStoreJackson
		}
	}
	return users.ForEnricher(reader, !g.options.DisableUserStoreStringDedup)
}

type userStoreStage struct{ document *model.RangerUserStore }

func (stage userStoreStage) EnrichContext(request *model.AccessRequest) error {
	request.UserStore = stage.document
	if request.Context == nil {
		request.Context = make(map[string]any)
	}
	if stage.document == nil {
		request.Context["USERSTORE"] = nil
	} else {
		request.Context["USERSTORE"] = stage.document
	}
	return nil
}
