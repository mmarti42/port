package userstoreretriever

import (
	"testing"
	"time"

	"github.com/mmarti42/port/internal/model"
)

func TestFirstUserKeyAndLastAttributeValue(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second model.RetrievedKeyOrigin
		interned      bool
	}{
		{"URL then file", model.RetrievedFieldName, model.RetrievedFresh, true},
		{"file then URL", model.RetrievedFresh, model.RetrievedFieldName, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newSourceMaps()
			for i, kind := range []model.RetrievedKeyOrigin{tc.first, tc.second} {
				value := []string{"first@mail", "last@mail"}[i]
				m.merge(attributes{"true": {"_emailAddress": value}}, model.RetrievedReferences{Users: []string{"true"}, Attributes: map[string][]string{"true": {"_emailAddress"}}}, kind)
			}
			store := model.NewRetrievedUserStore(time.Unix(0, 0), m.values).WithRetrievedReferences(m.references()).ForEnricher(model.UserStoreRetrieved, true)
			same, known := store.UserNameStringIdentities()["true"].Same(model.JSONBooleanString(true))
			if !known || same != tc.interned || store.UsersByEmail()["last@mail"] != "true" || len(store.UsersByEmail()) != 1 {
				t.Fatalf("interned=%v known=%v aliases=%v", same, known, store.UsersByEmail())
			}
		})
	}
}

func TestUncertainSourceOrderKeepsOnlyProvedReferences(t *testing.T) {
	rows := attributes{"true": {"_emailAddress": "shared@x"}, "false": {"_emailAddress": "shared@x"}, "other": {"attr": "true"}}
	m := newSourceMaps()
	m.merge(rows, model.RetrievedReferences{}, model.RetrievedFresh)
	live := model.NewRetrievedUserStore(time.Unix(0, 0), rows).WithRetrievedReferences(m.references()).ForEnricher(model.UserStoreRetrieved, true)
	cache, err := live.CacheJSON()
	if err != nil {
		t.Fatal(err)
	}
	jsonStore, err := model.ParseRangerUserStore(cache)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range []*model.RangerUserStore{live, jsonStore.ForEnricher(model.UserStoreCachedUnordered, true)} {
		ids := s.UserNameStringIdentities()
		if ids["true"].Known() || !ids["false"].Known() || !s.AmbiguousRetrievedEmails()["shared@x"] {
			t.Fatalf("phase %d accepted an ambiguous identity", i)
		}
		if same, known := ids["false"].Same(model.JSONBooleanString(false)); !known || same != (i == 1) {
			t.Fatalf("phase %d known=%v interned=%v", i, known, same)
		}
	}
	opaque := jsonStore.ForEnricher(model.UserStoreOpaque, true)
	if opaque.HasRetrievedReferences() {
		t.Fatal("raw transport acquired a retriever origin")
	}
	ids := opaque.UserNameStringIdentities()
	for _, name := range []string{"true", "false"} {
		if _, known := ids[name].Same(model.JSONBooleanString(name == "true")); known {
			t.Fatalf("raw transport inferred whether name %q is interned", name)
		}
	}
}
