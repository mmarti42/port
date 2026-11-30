package policystore

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestOriginalApacheGeoThroughStore(t *testing.T) {
	data, err := os.ReadFile("../../testdata/apache/policyengine/test_policyengine_geo.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ServiceName string
		ServiceDef  model.ServiceDef
		Tests       []struct {
			Name    string
			Request model.AccessRequest
			Result  model.AccessResult
		}
	}
	if err = json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err = json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	doc.ServiceDef.Name = "greenplum"
	wire["serviceDef"], err = json.Marshal(doc.ServiceDef)
	if err != nil {
		t.Fatal(err)
	}
	data, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewWithOptions(doc.ServiceName, Options{UseForwardedIPAddress: true, TrustedProxyAddresses: []string{"255.255.255.255", "128.101.101.101", "128.101.101.99"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Install(data, nil); err != nil {
		t.Fatal(err)
	}
	if len(doc.Tests) != 16 {
		t.Fatal("expected 16 original geo requests")
	}
	for _, tc := range doc.Tests {
		t.Run(tc.Name, func(t *testing.T) {
			if strings.HasPrefix(tc.Request.Resource.Elements["path"], "/finance/restricted/") && tc.Request.AccessType == "read" && slices.Contains(tc.Request.UserGroups, "finance") {
				expectPolicyScriptDenied(t, s, tc.Request, 3, nil)
				return
			}
			got, err := s.Evaluate(tc.Request)
			if err != nil || got.IsAllowed != tc.Result.IsAllowed || got.IsAudited != tc.Result.IsAudited || got.PolicyID != tc.Result.PolicyID {
				t.Fatalf("got %+v %v; want %+v", got, err, tc.Result)
			}
		})
	}
}

func TestSnapshotRetrieverClassesAreValidated(t *testing.T) {
	const base = `{"serviceName":"gp","serviceDef":{"name":"greenplum","resources":[{"name":"database"}],"accessTypes":[{"name":"select"}],"contextEnrichers":[%s]},"policies":[]}`
	for _, tc := range []struct {
		definition string
		allow      bool
		reason     string
	}{
		{`{"enricher":"org.apache.ranger.plugin.contextenricher.RangerTagEnricher","enricherOptions":{"tagRetrieverClassName":"custom.Retriever"}}`, false, "tagRetrieverClassName"},
		{`{"enricher":"org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher","enricherOptions":{"userStoreRetrieverClassName":"custom.Retriever"}}`, false, "userStoreRetrieverClassName"},
		{`{"enricher":"org.apache.ranger.plugin.contextenricher.RangerTagEnricher","enricherOptions":{"tagRetrieverClassName":"org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever","tagRefresherPollingInterval":60000}}`, true, ""},
		{`{"enricher":"org.apache.ranger.plugin.contextenricher.RangerTagEnricher","enricherOptions":{"tagRetrieverClassName":"org.apache.ranger.plugin.contextenricher.RangerFileBasedTagRetriever","serviceTagsFileName":"https://unopened.invalid/tags.json"}}`, true, ""},
	} {
		s, _ := New("gp")
		data := strings.Replace(base, "%s", tc.definition, 1)
		err := s.Install([]byte(data), nil)
		if tc.allow && err != nil || !tc.allow && (err == nil || !strings.Contains(err.Error(), tc.reason)) {
			t.Fatalf("%s: %v", tc.definition, err)
		}
	}
	definition := `{"enricher":"org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher","enricherOptions":{"userStoreRetrieverClassName":"org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever","retriever0_api":"userStoreURL=https://unopened.invalid/userstore"}}`
	data := []byte(strings.Replace(base, "%s", definition, 1))
	s, _ := New("gp")
	if err := s.Install(data, nil); err == nil || !strings.Contains(err.Error(), "materialized merged") {
		t.Fatalf("expected materialized snapshot diagnostic: %v", err)
	}
	users := []byte(`{"userStoreVersion":1,"userAttrMapping":{"alice":{"partner":"acme"}}}`)
	if err := s.InstallDocuments(Documents{Policies: data, UserStore: users}); err != nil {
		t.Fatal(err)
	}
	online, _ := NewWithOptions("gp", Options{UserStoreFromAdmin: true})
	if err := online.InstallDocuments(Documents{Policies: data, UserStore: users}); err == nil || !strings.Contains(err.Error(), "-userstore-source-file") {
		t.Fatalf("accepted ordinary Admin store as merged: %v", err)
	}
}

func TestTagRepositoryGeoAndOriginalDefinitionSurviveReload(t *testing.T) {
	const data = `{"serviceName":"gp","policyVersion":1,"serviceDef":{"name":"greenplum","resources":[{"name":"database"}],"accessTypes":[{"name":"select"}],"policyConditions":[{"name":"geo","evaluator":"org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}]},"policies":[{"id":12,"resources":{"database":{"values":["db"]}},"policyItems":[{"users":["alice"],"accesses":[{"type":"select"}],"conditions":[{"type":"geo","values":["ctx.getRequestContextAttribute('LOCATION_COUNTRY_CODE') == 'US'"]}]}]}],"tagPolicies":{"serviceName":"tags","serviceDef":{"name":"tag","resources":[{"name":"tag"}],"accessTypes":[{"name":"greenplum-select"}],"contextEnrichers":[{"enricher":"org.apache.ranger.plugin.contextenricher.RangerFileBasedGeolocationProvider","enricherOptions":{"FilePath":"/etc/ranger/geo/geo.txt"}}]},"policies":[]}}`
	s, _ := New("gp")
	if err := s.Install([]byte(data), nil); err != nil {
		t.Fatal(err)
	}
	request := model.AccessRequest{User: "alice", AccessType: "select", ClientIPAddress: "10.0.0.255", Resource: model.AccessResource{Elements: map[string]string{"database": "db"}}}
	expectPolicyScriptDenied(t, s, request, 12, nil)
	if len(s.View().state.policySource.TagPolicies.ServiceDef.ContextEnrichers) != 1 {
		t.Fatal("consuming known enrichers mutated snapshot metadata")
	}
	if err := s.InstallDocuments(Documents{UserStore: []byte(`{"userStoreVersion":1}`)}); err != nil {
		t.Fatal(err)
	}
	expectPolicyScriptDenied(t, s, request, 12, nil)
}
