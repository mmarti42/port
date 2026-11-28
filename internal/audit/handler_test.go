package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestBufferedDenyAndSequence(t *testing.T) {
	var stream bytes.Buffer
	g := NewGroup(NewJSONSink(&stream))
	g.Process(Event{Result: 1, Policy: 1}, true)
	g.Process(Event{Result: 0, Policy: 2}, false)
	g.Process(Event{Result: 0, Policy: 3}, true)
	g.Process(Event{Result: 1, Policy: 4}, true)
	if stream.Len() != 0 {
		t.Fatal("flushed before Close")
	}
	g.Close()
	g.Close()
	var event Event
	if err := json.Unmarshal(stream.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Policy != 3 || event.Sequence != 3 || !strings.HasSuffix(event.ID, "-2") {
		t.Fatalf("%+v", event)
	}
}
