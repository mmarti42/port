package policyengine

import (
	"encoding/json"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestPolicyTimeWindowsPrecedeAuditAndAuthorization(t *testing.T) {
	def := model.ServiceDef{Resources: []model.ResourceDef{{Name: "table"}}, AccessTypes: []model.AccessTypeDef{{Name: "select"}}}
	temporary := model.Policy{ID: 17, Resources: map[string]model.PolicyResource{"table": {Values: []string{"orders"}}},
		PolicyItems: []model.PolicyItem{{Groups: []string{"public"}, Accesses: []model.PolicyItemAccess{{Type: "select"}}}},
		ValiditySchedules: []json.RawMessage{
			json.RawMessage(`{"endTime":"2024/12/25 00:00:00","timeZone":"GMT"}`),
			json.RawMessage(`{"startTime":"2025/01/02 10:20:00","endTime":"2025/01/03 11:30:00","timeZone":"Asia/Kolkata"}`),
		},
	}
	engine, err := New(def, []model.Policy{temporary}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		raw     string
		allowed bool
	}{
		{`"20241225-00:00:00.000+0000"`, true}, {`"20241225-00:00:00.001+0000"`, false},
		{`"2025-01-02T04:49:59Z"`, false}, {`"2025-01-02T04:50:00Z"`, true},
		{`"2025-01-03T06:00:00Z"`, true}, {`"2025-01-03T06:00:00.001Z"`, false},
	} {
		var at model.AccessTime
		if err := json.Unmarshal([]byte(tc.raw), &at); err != nil {
			t.Fatal(err)
		}
		got, err := engine.Evaluate(model.AccessRequest{User: "alice", AccessType: "select", AccessTime: &at, Resource: model.AccessResource{Elements: map[string]string{"table": "orders"}}})
		if err != nil || !got.IsAccessDetermined || got.IsAllowed != tc.allowed || got.IsAudited != tc.allowed {
			t.Fatalf("%s: %+v, %v", tc.raw, got, err)
		}
	}
}
