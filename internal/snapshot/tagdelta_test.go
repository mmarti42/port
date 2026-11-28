package snapshot

import (
	"encoding/json"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestTagDeltaMovesRemovesAndPreserves(t *testing.T) {
	start := []byte(`{"serviceName":"gp","tagVersion":1,"tagDefinitions":{"1":{"name":"SENSITIVE"}},"tags":{"100":{"type":"SENSITIVE"},"101":{"type":"OLD"}},"serviceResources":[{"id":5,"resourceSignature":"old"},{"id":6,"resourceSignature":"same"}],"resourceToTagIds":{"5":[100],"6":[101]},"extension":{"id":9007199254740993}}`)
	delta := []byte(`{"serviceName":"gp","tagVersion":2,"isDelta":true,"tags":{"101":{"type":""},"102":{"type":"NEW"}},"serviceResources":[{"id":5,"resourceSignature":"new"},{"id":6,"resourceSignature":""},{"id":7,"resourceSignature":"another"}],"resourceToTagIds":{"5":[102],"7":[100]}}`)
	full, err := ApplyTagDelta(start, delta)
	if err != nil {
		t.Fatal(err)
	}
	tags, err := model.ParseServiceTags(full)
	if err != nil || tags.IsDelta || *tags.TagVersion != 2 || len(tags.ServiceResources) != 2 || len(tags.Tags) != 2 || len(tags.ResourceToTagIDs) != 2 || tags.ResourceToTagIDs[5][0] != 102 {
		t.Fatal(tags, err)
	}
	if _, ok := tags.Tags[101]; ok {
		t.Fatal("removed tag survived")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(full, &fields); err != nil || string(fields["extension"]) != `{"id":9007199254740993}` {
		t.Fatal(fields, err)
	}
	for _, bad := range []string{`{"isDelta":true,"serviceName":"other","tagVersion":3}`, `{"isDelta":true,"serviceName":"gp","tagVersion":1}`, `{"isDelta":true,"serviceName":"gp","tagVersion":3,"isTagsDeduped":true}`} {
		if _, err := ApplyTagDelta(full, []byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
