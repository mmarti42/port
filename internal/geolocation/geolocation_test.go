package geolocation

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

type fixture struct {
	Definitions []json.RawMessage
	Cases       []testCase
	CustomData  []struct {
		Name, Data string
		Dot        bool
		Cases      []testCase
	}
}
type testCase struct {
	IP         string
	Attributes map[string]string
}

func TestSharedGeolocationFixtures(t *testing.T) {
	data, err := os.ReadFile("../../testdata/apache/contextenricher/geolocation_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture fixture
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	providers, err := New(fixture.Definitions, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range fixture.Cases {
		t.Run(tc.IP, func(t *testing.T) {
			request := model.AccessRequest{ClientIPAddress: tc.IP}
			if err := providers.EnrichContext(&request); err != nil {
				t.Fatal(err)
			}
			want := make(map[string]any)
			for _, prefix := range []string{"FORMAT_LONG_", "FORMAT_DOT_"} {
				for key, value := range tc.Attributes {
					want["LOCATION_"+prefix+key] = value
				}
			}
			if len(want) == 0 && len(request.Context) == 0 {
				return
			}
			if !reflect.DeepEqual(request.Context, want) {
				t.Fatalf("got %#v; want %#v", request.Context, want)
			}
		})
	}
	for _, dataset := range fixture.CustomData {
		t.Run(dataset.Name, func(t *testing.T) {
			db, err := parse(strings.NewReader(dataset.Data), dataset.Dot)
			if err != nil {
				t.Fatal(err)
			}
			p := provider{database: db}
			for _, tc := range dataset.Cases {
				request := model.AccessRequest{ClientIPAddress: tc.IP}
				if err = p.EnrichContext(&request); err != nil {
					t.Fatal(err)
				}
				want := make(map[string]any)
				for key, value := range tc.Attributes {
					want["LOCATION_"+key] = value
				}
				if len(want) == 0 && len(request.Context) == 0 {
					continue
				}
				if !reflect.DeepEqual(request.Context, want) {
					t.Errorf("%s: got %#v; want %#v", tc.IP, request.Context, want)
				}
			}
		})
	}
}

func definition(path string, force bool) []json.RawMessage {
	raw, _ := json.Marshal(map[string]any{"enricher": ProviderClass, "enricherOptions": map[string]any{"FilePath": path, "ForceRead": force}})
	return []json.RawMessage{raw}
}
func TestFileReloadForceReadAndFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.txt")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("FROM,TO,CODE\n1.0.0.0,1.0.0.255,OLD\n")
	old, err := New(definition(path, false), nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(p *Providers, want string) {
		t.Helper()
		req := model.AccessRequest{ClientIPAddress: "1.0.0.1"}
		if err := p.EnrichContext(&req); err != nil || req.Context["LOCATION_CODE"] != want {
			t.Fatal(req, err)
		}
	}
	write("FROM,TO,CODE\n1.0.0.0,1.0.0.255,NEW\n")
	reused, err := New(definition(path, false), old)
	if err != nil {
		t.Fatal(err)
	}
	check(reused, "OLD")
	updated, err := New(definition(path, true), reused)
	if err != nil {
		t.Fatal(err)
	}
	check(updated, "NEW")
	check(old, "OLD")
	write("INVALID_METADATA\n")
	fallback, err := New(definition(path, true), updated)
	if err != nil {
		t.Fatal(err)
	}
	check(fallback, "NEW")
	if _, err = New(definition(path, true), nil); err == nil {
		t.Fatal("accepted invalid initial metadata")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	fallback, err = New(definition(path, true), updated)
	if err != nil {
		t.Fatal(err)
	}
	check(fallback, "NEW")
	if _, err = New(definition(path, true), nil); err == nil {
		t.Fatal("accepted absent initial file")
	}
}

func TestNoMatchDoesNotEraseExistingContext(t *testing.T) {
	p, err := New([]json.RawMessage{json.RawMessage(`{"enricher":"org.apache.ranger.plugin.contextenricher.RangerFileBasedGeolocationProvider","enricherOptions":{"FilePath":"/etc/ranger/geo/geo.txt"}}`)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := model.AccessRequest{ClientIPAddress: "128.101.101.99", Context: map[string]any{"LOCATION_COUNTRY_CODE": "existing", "unrelated": 1}}
	if err = p.EnrichContext(&req); err != nil || req.Context["LOCATION_COUNTRY_CODE"] != "existing" || req.Context["unrelated"] != 1 {
		t.Fatal(req, err)
	}
}
