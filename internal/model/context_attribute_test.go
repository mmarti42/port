package model

import "testing"

func TestCallerContextAttribute(t *testing.T) {
	for _, name := range []string{"office.code", "команда", "Mixed_Case", "REGION", "clientType", "requestData"} {
		if !CallerContextAttribute(name) {
			t.Errorf("lost caller attribute %q", name)
		}
	}
	for _, name := range []string{"", " ", "token:USER", "token:OWNER", "USERSTORE", "TAGS", "RESOURCE_ZONE_NAMES", "ISREQUESTPREPROCESSED", "_REQUEST", "LOCATION_FORMAT_DOT_COUNTRY_CODE", "\ufffd", "\xed\xa0\x80"} {
		if CallerContextAttribute(name) {
			t.Errorf("unproven caller attribute %q", name)
		}
	}
}

func TestNativeSharedStringEvidence(t *testing.T) {
	source := SharedJavaString()
	if same, known := source.Same(source); !same || !known {
		t.Fatal("two readings of one native String must retain their identity")
	}
	for _, other := range []JavaStringIdentity{SharedJavaString(), FreshJavaString("x"), JSONBooleanString(true), {}} {
		for _, pair := range [][2]JavaStringIdentity{{source, other}, {other, source}} {
			if _, known := pair[0].Same(pair[1]); known {
				t.Fatal("an opaque native reference cannot distinguish another source")
			}
		}
	}
}
