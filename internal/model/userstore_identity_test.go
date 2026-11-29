package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"
)

type emailOriginObservation struct {
	Users      []string
	Attributes map[string][]string
	Lookups    map[string]struct {
		Name                string
		SameTrue, SameFalse bool
	}
}

func TestJavaUserStoreReferenceOrigins(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/requestscripts/email-origins/model.json")
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := os.ReadFile("../../testdata/greenplum/requestscripts/email-origins/verification.json")
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct{ Artifacts map[string]string }
	if err := json.Unmarshal(metadata, &receipt); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if receipt.Artifacts["model.json"] != hex.EncodeToString(sum[:]) {
		t.Fatal("changed Java origin fixture")
	}
	var fixture struct {
		Java  string
		Cases []struct {
			Name, Reader, Document, CacheDocument string
			Dedup                                 bool
			Expected                              emailOriginObservation
			Restores                              []struct {
				Dedup    bool
				Expected emailOriginObservation
			}
		}
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 36 || fixture.Java != "17.0.21+9" {
		t.Fatal("reference corpus changed")
	}
	assert := func(s *RangerUserStore, want emailOriginObservation) {
		t.Helper()
		if !slices.Equal(s.display.users, want.Users) {
			t.Fatalf("users %v != Java %v", s.display.users, want.Users)
		}
		for user, keys := range want.Attributes {
			if !slices.Equal(s.display.references.attributes[user], keys) {
				t.Fatalf("%s attributes %v != Java %v", user, s.display.references.attributes[user], keys)
			}
		}
		ids := s.UserNameStringIdentities()
		for email, expected := range want.Lookups {
			name := s.UsersByEmail()[email]
			if name != expected.Name {
				t.Fatalf("email %s mapped %q != Java %q", email, name, expected.Name)
			}
			for _, check := range []struct {
				id   JavaStringIdentity
				want bool
			}{{JSONBooleanString(true), expected.SameTrue}, {JSONBooleanString(false), expected.SameFalse}} {
				same, known := ids[name].Same(check.id)
				if !known || same != check.want {
					t.Fatalf("email=%s name=%s same=%v known=%v != Java %v", email, name, same, known, check.want)
				}
			}
		}
	}
	for _, row := range fixture.Cases {
		t.Run(row.Name, func(t *testing.T) {
			doc, err := ParseRangerUserStore([]byte(row.Document))
			if err != nil {
				t.Fatal(err)
			}
			reader := UserStoreJackson
			if row.Reader == "gson" {
				reader = UserStoreGson
			}
			prepared := doc.ForEnricher(reader, row.Dedup)
			assert(prepared, row.Expected)
			cache, err := prepared.CacheJSON()
			if err != nil {
				t.Fatal(err)
			}
			for _, restored := range row.Restores {
				loaded, err := ParseRangerUserStore(cache)
				if err != nil {
					t.Fatal(err)
				}
				assert(loaded.ForEnricher(UserStoreJackson, restored.Dedup), restored.Expected)
				javaCache, err := ParseRangerUserStore([]byte(row.CacheDocument))
				if err != nil {
					t.Fatal(err)
				}
				assert(javaCache.ForEnricher(UserStoreJackson, restored.Dedup), restored.Expected)
			}
			// Preparation is a copy. Its origin map is immutable to callers.
			if got := doc.UserNameStringIdentities(); len(got) != 0 {
				t.Fatal("input document mutated")
			}
			origins := prepared.UserNameStringIdentities()
			delete(origins, "true")
			if !prepared.UserNameStringIdentities()["true"].Known() {
				t.Fatal("returned map modified accepted origins")
			}
			opaque := doc.ForEnricher(UserStoreOpaque, row.Dedup)
			for _, id := range opaque.UserNameStringIdentities() {
				if _, known := id.Same(JSONBooleanString(true)); known {
					t.Fatal("materialized opaque transport inferred interning")
				}
				if _, known := id.Same(FreshJavaString("native")); known {
					t.Fatal("materialized opaque transport inferred a native alias")
				}
			}
		})
	}
	if same, known := javaInternedString("Aa").Same(javaInternedString("Aa")); !known || !same {
		t.Fatal("proved interns from separate parses differ")
	}
	if same, _ := javaInternedString("Aa").Same(FreshJavaString("Aa")); same {
		t.Fatal("equal text manufactured an interned reference")
	}
	var forged RangerUserStore
	if err := json.Unmarshal([]byte(`{"userAttrMapping":{"true":{"_emailAddress":"alias@example.test"}},"references":{"names":{"true":true}},"display":{"prepared":true}}`), &forged); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(forged.UserNameStringIdentities(), map[string]JavaStringIdentity(nil)) {
		t.Fatal("JSON forged trusted metadata")
	}
	t.Log("36 original reader/dedup and 72 genuine cache observations matched")
}
