package model

import "testing"

func TestServiceTagsGsonLongCompatibility(t *testing.T) {
	tags, err := ParseServiceTags([]byte(`{"serviceName":"hive","tagVersion":8,"tags":{"1":{"type":"PII"}},"resourceToTagIds":{"12":[1,"2","9223372036854775807"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	ids := tags.ResourceToTagIDs[12]
	if tags.ServiceName != "hive" || *tags.TagVersion != 8 || tags.Tags[1].Type != "PII" || len(ids) != 3 || ids[0] != 1 || ids[1] != 2 || ids[2] != 9223372036854775807 {
		t.Fatalf("tags=%+v", tags)
	}
	for _, value := range []string{`"not-decimal"`, `"9223372036854775808"`, `1.5`, `null`, `true`} {
		if _, err := ParseServiceTags([]byte(`{"resourceToTagIds":{"12":[` + value + `]}}`)); err == nil {
			t.Errorf("accepted invalid ID %s", value)
		}
	}
}
