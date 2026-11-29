package userstoreretriever

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

type observation struct {
	Users   []string
	Aliases map[string]string
}

func cacheUserNames(t *testing.T, cache []byte) []string {
	t.Helper()
	var data struct{ UserAttrMapping json.RawMessage }
	if err := json.Unmarshal(cache, &data); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data.UserAttrMapping))
	if _, err := decoder.Token(); err != nil {
		t.Fatal(err)
	}
	var names []string
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, key.(string))
		var attrs json.RawMessage
		if err = decoder.Decode(&attrs); err != nil {
			t.Fatal(err)
		}
	}
	return names
}

func TestStockFileUserOrder(t *testing.T) {
	type expected struct {
		Name                                       string
		FileUsers                                  [][]string
		LiveTrue, LiveFalse, CacheTrue, CacheFalse observation
	}
	const base = "../../testdata/greenplum/userstore/"
	read := func(name string, into any) {
		t.Helper()
		contents, err := os.ReadFile(base + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(contents, into); err != nil {
			t.Fatal(err)
		}
	}
	var corpus struct {
		Cases []struct {
			Name  string
			Files []string
		}
	}
	var observed []expected
	read("file-order.json", &corpus)
	read("file-order-expected.json", &observed)
	if len(corpus.Cases) != len(observed) || len(observed) < 30 {
		t.Fatal("incomplete source corpus")
	}
	orderMatches, aliasMatches, totalOrders, totalAliases := 0, 0, 0, 0
	totalFiles := 0
	for i, tc := range corpus.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			want := observed[i]
			if want.Name != tc.Name {
				t.Fatal("Java profile mismatch")
			}
			opts := make(map[string]*string)
			var optionNames []string
			dir := t.TempDir()
			for j, file := range tc.Files {
				path := filepath.Join(dir, fmt.Sprintf("users-%d.properties", j))
				if err := os.WriteFile(path, []byte(file), 0600); err != nil {
					t.Fatal(err)
				}
				var order model.RetrievedReferences
				if _, err := fromFile(path, "", "_emailAddress", &order); err != nil || !slices.Equal(order.Users, want.FileUsers[j]) {
					t.Errorf("file %d: got order %v, Java %v, err %v", j, order.Users, want.FileUsers[j], err)
				}
				totalFiles++
				opt := fmt.Sprintf("retriever_%d_api", j)
				value := "attrName=_emailAddress,dataFile=" + path
				optionNames = append(optionNames, opt)
				opts[opt] = &value
			}
			r, err := New(opts, Environment{OptionOrder: optionNames})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := r.Refresh(context.Background(), 0)
			if err != nil {
				t.Fatal(err)
			}
			reader := model.UserStoreJackson
			if !raw.RetrievedOrderKnown() {
				reader = model.UserStoreCachedUnordered
			}
			check := func(label string, store *model.RangerUserStore, expect observation) {
				t.Helper()
				cache, err := store.CacheJSON()
				if err != nil {
					t.Fatal(err)
				}
				names := cacheUserNames(t, cache)
				totalOrders++
				if slices.Equal(names, expect.Users) {
					orderMatches++
				} else {
					t.Errorf("%s order %s: have %v, Java %v", tc.Name, label, names, expect.Users)
				}
				aliases := store.UsersByEmail()
				ok := 0
				for email, user := range expect.Aliases {
					totalAliases++
					if !store.AmbiguousRetrievedEmails()[email] && aliases[email] == user {
						aliasMatches++
						ok++
					}
				}
				if ok != len(expect.Aliases) || !reflect.DeepEqual(aliases, expect.Aliases) {
					t.Errorf("%s aliases %s %d/%d; have %v, ambiguity %v, Java %v", tc.Name, label, ok, len(expect.Aliases), aliases, store.AmbiguousRetrievedEmails(), expect.Aliases)
				}
			}
			for _, dedup := range []bool{false, true} {
				live := raw.ForEnricher(model.UserStoreRetrieved, dedup)
				expectedLive, expectedCache := want.LiveFalse, want.CacheFalse
				if dedup {
					expectedLive, expectedCache = want.LiveTrue, want.CacheTrue
				}
				check(fmt.Sprintf("live/%t", dedup), live, expectedLive)
				cache, err := live.CacheJSON()
				if err != nil {
					t.Fatal(err)
				}
				reloaded, err := model.ParseRangerUserStore(cache)
				if err != nil {
					t.Fatal(err)
				}
				check(fmt.Sprintf("cache/%t", dedup), reloaded.ForEnricher(reader, dedup), expectedCache)
			}
		})
	}
	t.Logf("FILE_ORDER_PARITY files=%d orders=%d/%d email-lookups=%d/%d", totalFiles, orderMatches, totalOrders, aliasMatches, totalAliases)
}
