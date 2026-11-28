package policystore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policyengine"
	"github.com/mmarti42/port/internal/tagenricher"
)

// The stock JUnit classes run in verify-pdp. This test consumes the identical
// resources and Java observations for the operations used by the Go engines.
func TestStockServiceModel(t *testing.T) {
	root := "../../testdata/apache"
	read := func(path string, target any) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, target); err != nil {
			t.Fatal(err)
		}
	}
	var observed struct {
		Templates  map[string]map[string]string
		Normalized map[string]map[string][]string
		Tags       map[string][]string
	}
	read("stock-model/model-observations.json", &observed)
	for name, want := range observed.Templates {
		var definition model.ServiceDef
		read("admin/service-defs/test-"+name+"-servicedef.json", &definition)
		got := make(map[string]string)
		for key, path := range buildResourceTemplates(definition) {
			got[key] = strings.Join(path, "/")
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s templates: %v; Java %v", name, got, want)
		}
	}
	var doc struct {
		ServiceDef  model.ServiceDef
		TagPolicies struct{ ServiceDef model.ServiceDef }
	}
	read("stock-model/test_servicedef-normalize.json", &doc)
	normalized, err := policyengine.NormalizeTagServiceDef(doc.TagPolicies.ServiceDef, doc.ServiceDef.Name)
	if err != nil {
		t.Fatal(err)
	}
	sections := map[string][]model.AccessTypeDef{
		"access": normalized.AccessTypes,
		"marker": normalized.MarkerAccessTypes,
		"mask":   normalized.DataMaskDef.AccessTypes,
		"filter": normalized.RowFilterDef.AccessTypes,
	}
	for section, types := range sections {
		got := make(map[string][]string)
		for _, at := range types {
			got[at.Name] = append([]string{}, at.ImpliedGrants...)
		}
		if !reflect.DeepEqual(got, observed.Normalized[section]) {
			t.Errorf("%s access section: %v; Java %v", section, got, observed.Normalized[section])
		}
	}
	var serviceTags model.ServiceTags
	read("stock-model/tag-assignments.json", &serviceTags)
	def := model.ServiceDef{Name: "greenplum", Resources: []model.ResourceDef{{Name: "database"}}}
	enricher, err := tagenricher.New(def, &serviceTags)
	if err != nil {
		t.Fatal(err)
	}
	assignments := make(map[string][]string)
	for _, res := range serviceTags.ServiceResources {
		key := strconv.FormatInt(*res.ID, 10)
		req := model.AccessRequest{Resource: model.AccessResource{Elements: map[string]string{"database": res.ResourceElements["database"].Values[0]}}}
		tags, err := enricher.Enrich(req)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, tag := range tags {
			got = append(got, tag.Type+"/"+tag.Attributes["level"])
		}
		slices.Sort(got)
		assignments[key] = got
	}
	if !reflect.DeepEqual(assignments, observed.Tags) {
		t.Errorf("assigned tags: got %v; Java %v", assignments, observed.Tags)
	}
}
