package snapshot

import "testing"

func TestDeltaRetainsResourceAndTagAuditModes(t *testing.T) {
	const identity = `"serviceName":"gp","serviceDef":{"name":"greenplum"}`
	const tag = `"serviceName":"tags","serviceDef":{"name":"tag"}`
	base, err := Parse([]byte(`{` + identity + `,"policyVersion":1,"auditMode":"audit-all","policies":[],"tagPolicies":{` + tag + `,"auditMode":"audit-none","policies":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	next, err := ApplyPolicyDelta(base, []byte(`{`+identity+`,"policyVersion":2,"auditMode":"audit-none","policyDeltas":[],"tagPolicies":{`+tag+`,"auditMode":"audit-all"}}`))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Parse(next)
	if err != nil {
		t.Fatal(err)
	}
	if *decoded.AuditMode != "audit-all" || *decoded.TagPolicies.AuditMode != "audit-none" {
		t.Fatalf("unexpected audit modes in %s", next)
	}
}

func TestPolicyDeltaResourceTagsZones(t *testing.T) {
	const head = `"serviceName":"gp","serviceDef":{"name":"greenplum"}`
	base, err := Parse([]byte(`{` + head + `,"policyVersion":4,"policies":[{"id":9}],"tagPolicies":{"serviceName":"tags","serviceDef":{"name":"tag"},"policies":[{"id":20}]},"securityZones":{"private":{"zoneName":"private","policies":[{"id":31}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	input := []byte(`{` + head + `,"policyVersion":5,"policyDeltas":[{"changeType":0,"policy":{"id":8,"serviceType":"greenplum","future":"kept"}},{"changeType":1,"policy":{"id":9,"serviceType":"greenplum","version":6}},{"changeType":2,"policy":{"id":20,"serviceType":"tag"}}],"tagPolicies":{"serviceName":"tags","serviceDef":{"name":"tag"}},"securityZones":{"private":{"containsAssociatedTagService":true,"policyDeltas":[{"changeType":1,"policy":{"id":31,"serviceType":"greenplum","version":3}}]}}}`)
	full, err := ApplyPolicyDelta(base, input)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Parse(full)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Policies) != 2 || out.Policies[0].ID != 8 || string(out.Policies[0].Field("future")) != `"kept"` || *out.Policies[1].Version != 6 || len(out.TagPolicies.Policies) != 0 || *out.SecurityZones["private"].Policies[0].Version != 3 {
		t.Fatalf("%s", full)
	}
	if base.Policies[0].Version != nil || len(base.TagPolicies.Policies) != 1 {
		t.Fatal("changed the previous generation")
	}
}

func TestPolicyDeltaCannotReuseAnotherRepository(t *testing.T) {
	const head = `"serviceName":"gp","serviceDef":{"name":"greenplum"}`
	base, err := Parse([]byte(`{` + head + `,"serviceId":3,"policyVersion":1,"policies":[],"tagPolicies":{"serviceName":"old-tags","serviceId":11,"serviceDef":{"name":"tag"},"policies":[{"id":45}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{
		`"serviceId":6,"policyDeltas":[]`,
		`"policyDeltas":[{"changeType":2,"policy":{"id":45,"serviceType":"tag"}}]`,
		`"policyDeltas":[],"tagPolicies":{"serviceName":"new-tags","serviceId":12,"serviceDef":{"name":"tag"}}`,
	} {
		if _, err := ApplyPolicyDelta(base, []byte(`{`+head+`,"policyVersion":2,`+change+`}`)); err == nil {
			t.Fatal("accepted delta for a different repository", change)
		}
	}
}
