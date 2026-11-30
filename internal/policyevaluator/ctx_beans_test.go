package policyevaluator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/model"
)

func TestContextBeansNativeRequest(t *testing.T) {
	root := "../../testdata/greenplum/requestscripts/ctx-beans"
	read := func(file string, dest any) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, dest); err != nil {
			t.Fatal(err)
		}
	}
	var fixture struct {
		Profiles   map[string]map[string]json.RawMessage
		Conditions map[string]string
	}
	var golden map[string]bool
	var policy struct{ ServiceDef model.ServiceDef }
	read("native.json", &fixture)
	read("native-results.json", &golden)
	read("policies.json", &policy)
	schema, err := NewServiceSchema(policy.ServiceDef)
	if err != nil || len(golden) != 32 {
		t.Fatalf("fixture: %v, %d results", err, len(golden))
	}
	for name, fields := range fixture.Profiles {
		packet := map[string]any{"user": "alice", "accessType": "select"}
		if session, ok := fields["sessionId"]; ok {
			packet["sessionId"] = session
		}
		if db, ok := fields["database"]; ok {
			packet["resource"] = map[string]any{"elements": map[string]json.RawMessage{"database": db}}
		}
		raw, err := json.Marshal(packet)
		if err != nil {
			t.Fatal(err)
		}
		var req model.AccessRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		var restored model.AccessRequest
		if err := json.Unmarshal(encoded, &restored); err != nil || restored.SessionIDSpecified != req.SessionIDSpecified || restored.SessionID != req.SessionID {
			t.Fatalf("%s roundtrip changed sessionId: %v", name, err)
		}
		restored.ContextResource = schema.ResourceString(restored.Resource)
		for condition, source := range fixture.Conditions {
			p, err := compileScript(condition, source)
			if err != nil {
				t.Fatal(err)
			}
			got, err := runScript(scriptCondition{program: p}, restored)
			key := name + "/" + condition
			if want, ok := golden[key]; !ok || err != nil || got != want {
				t.Errorf("%s: got %v %v, expected %v", key, got, err, want)
			}
		}
	}
}

func TestContextBeanIPCodeUnits(t *testing.T) {
	var req model.AccessRequest
	if err := json.Unmarshal([]byte(`{"clientIPAddress":"\ud800","remoteIPAddress":"\udfff","forwardedAddresses":["\ud800",""]}`), &req); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var restored model.AccessRequest
	if err := json.Unmarshal(encoded, &restored); err != nil || !restored.ClientIPSpecified || !restored.RemoteIPSpecified ||
		restored.ClientIPAddress != jtext.FromUnits([]uint16{0xd800}) || restored.RemoteIPAddress != jtext.FromUnits([]uint16{0xdfff}) ||
		len(restored.ForwardedIPAddresses) != 2 || restored.ForwardedIPAddresses[0] != restored.ClientIPAddress || restored.ForwardedIPAddresses[1] != "" {
		t.Fatalf("request IP fields lost code units or presence: %s (%v)", encoded, err)
	}
}
