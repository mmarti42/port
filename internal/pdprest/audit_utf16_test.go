package pdprest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"

	"github.com/mmarti42/port/internal/audit"
	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/policystore"
)

type auditCapture struct {
	delegate audit.Sink
	events   []audit.Event
}

func (s *auditCapture) WriteAudit(e audit.Event) error {
	s.events = append(s.events, e)
	return s.delegate.WriteAudit(e)
}

func TestHTTPAuditPreservesEventUserUTF16(t *testing.T) {
	var rows []struct {
		Request             json.RawMessage
		Result              json.RawMessage
		EventUserUnits      []uint16
		JSONStringUserUnits []uint16
	}
	data, err := os.ReadFile("../../testdata/greenplum/audit/utf16-events.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &rows); err != nil || len(rows) != 9 {
		t.Fatalf("fixture: %v rows%d", err, len(rows))
	}
	policies, err := os.ReadFile("../../testdata/greenplum/requestprocessor/utf16_principals/policies.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err = json.Unmarshal(policies, &doc); err != nil {
		t.Fatal(err)
	}
	doc["auditMode"] = json.RawMessage(`"audit-all"`)
	policies, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	capture := &auditCapture{delegate: audit.NewJSONSink(&stream)}
	s, err := policystore.NewWithOptions("gpdb_dev", policystore.Options{Audit: capture, AuditAppType: "audit-probe"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.InstallDocuments(policystore.Documents{Policies: policies}); err != nil {
		t.Fatal(err)
	}
	h, err := New(s, "gpdb_dev", func(*http.Request) string { return "delegate" }, map[string][]string{"gpdb_dev": {"delegate"}})
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range rows {
		stream.Reset()
		capture.events = nil
		r := httptest.NewRequest("POST", "/authz/v1/authorize", bytes.NewReader(row.Request))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("case%d HTTP%d %s", i, w.Code, w.Body.String())
		}
		var result, expected any
		if err = json.Unmarshal(row.Result, &expected); err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(w.Body.Bytes(), &result); err != nil || !reflect.DeepEqual(result, expected) {
			t.Fatalf("case%d response %s", i, w.Body.String())
		}
		if len(capture.events) != 1 {
			t.Fatalf("case%d events%d", i, len(capture.events))
		}
		if got := jtext.Units(capture.events[0].User); !reflect.DeepEqual(got, row.EventUserUnits) {
			t.Fatalf("case%d event units%v want%v", i, got, row.EventUserUnits)
		}
		var event struct {
			User jtext.String `json:"reqUser"`
		}
		if err = json.Unmarshal(stream.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if got := jtext.Units(string(event.User)); !reflect.DeepEqual(got, row.JSONStringUserUnits) {
			t.Fatalf("case%d JSON reqUser units%v want%v; %s", i, got, row.JSONStringUserUnits, stream.String())
		}
	}
}
