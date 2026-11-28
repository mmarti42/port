package policystore

import (
	"testing"
)

func TestTagDownloadEffectiveProvider(t *testing.T) {
	const admin = "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever"
	def := func(class string, enabled bool) any {
		opts := map[string]string{"tagRetrieverClassName": class}
		if !enabled {
			opts["IsEnabled"] = "false"
		}
		return map[string]any{"name": "TagEnricher", "enricher": tagEnricherClass, "enricherOptions": opts}
	}
	document := func(resource, tag []any) map[string]any {
		doc := tagRepositoryDocument(t, "full.json")
		doc["serviceDef"].(map[string]any)["contextEnrichers"] = resource
		doc["tagPolicies"].(map[string]any)["serviceDef"].(map[string]any)["contextEnrichers"] = tag
		return doc
	}
	active := []any{def(admin, true)}
	file := []any{def(fileTagRetriever, true)}
	for _, tc := range []struct {
		name          string
		resource, tag []any
		options       Options
		need, named   bool
	}{
		{"resource", active, nil, Options{}, true, true},
		{"tag", nil, active, Options{}, true, true},
		{"mixed", active, file, Options{}, true, true},
		{"file", nil, file, Options{}, false, false},
		{"implicit", nil, nil, Options{}, true, false},
		{"declaration disabled", []any{def(admin, false)}, nil, Options{}, false, false},
		{"retrieval disabled", active, nil, Options{DisableTagRetriever: true}, false, false},
		{"enrichment disabled", active, nil, Options{DisableContextEnrichers: true}, false, false},
		{"tag policies disabled", nil, active, Options{DisableTagPolicyEvaluation: true}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := NewWithOptions("gpdb_dev", tc.options)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := store.View().TagDownload(encodeTagDocument(t, document(tc.resource, tc.tag)))
			if err != nil || plan.Needed != tc.need || plan.ExplicitAdmin != tc.named || plan.NewRetriever != tc.named || plan.CachedAdmin {
				t.Fatal(plan, err)
			}
		})
	}
	store, err := New("gpdb_dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InstallUpdate(store.View(), Documents{Policies: encodeTagDocument(t, document(active, nil)), Tags: []byte(`{"serviceName":"gpdb_dev"}`)}); err != nil {
		t.Fatal(err)
	}
	// The expanded delta header describes a file source, while an existing
	// repository shares its original Admin enricher with the clone.
	update := document(file, nil)
	update["policyDeltas"] = []any{}
	delta, err := store.View().TagDownload(encodeTagDocument(t, update))
	if err != nil || !delta.ExplicitAdmin || !delta.CachedAdmin || delta.NewRetriever {
		t.Fatal(delta, err)
	}
	remove := document(file, nil)
	next, err := store.View().TagDownload(encodeTagDocument(t, remove))
	if err != nil || next.Needed || next.ExplicitAdmin || next.NewRetriever {
		t.Fatal(next, err)
	}
	steady, err := store.View().TagDownload(nil)
	if err != nil || !steady.CachedAdmin || !steady.ExplicitAdmin || steady.NewRetriever || store.Versions().Tags != -1 {
		t.Fatal(steady, err)
	}
}
