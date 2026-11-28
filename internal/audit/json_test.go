package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/mmarti42/port/internal/jtext"
)

func TestJavaAuditJSONAndUTF8FileBoundaries(t *testing.T) {
	var rows []struct {
		EventUserUnits, JSONStringUserUnits, FileUserUnits []uint16
		FileLogSuccess                                     bool
	}
	data, err := os.ReadFile("../../testdata/greenplum/audit/utf16-events.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &rows); err != nil || len(rows) != 9 {
		t.Fatalf("fixture %v count%d", err, len(rows))
	}
	for i, row := range rows {
		if !row.FileLogSuccess {
			t.Fatalf("Java file failure at%d", i)
		}
		event := Event{User: jtext.FromUnits(row.EventUserUnits)}
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		var restored Event
		if err = json.Unmarshal(raw, &restored); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(event, restored) {
			t.Fatalf("Event JSON roundtrip lost UTF-16 in case%d", i)
		}
		for _, dest := range []struct {
			name    string
			newSink func(*bytes.Buffer) Sink
			want    []uint16
		}{
			{"json", func(w *bytes.Buffer) Sink { return NewJSONSink(w) }, row.JSONStringUserUnits},
			{"file", func(w *bytes.Buffer) Sink { return NewFileSink(w) }, row.FileUserUnits},
		} {
			var output bytes.Buffer
			if err = dest.newSink(&output).WriteAudit(event); err != nil {
				t.Fatal(err)
			}
			var wire struct {
				User jtext.String `json:"reqUser"`
			}
			if err = json.Unmarshal(output.Bytes(), &wire); err != nil {
				t.Fatal(err)
			}
			if got := jtext.Units(string(wire.User)); !reflect.DeepEqual(got, dest.want) {
				t.Fatalf("case%d %s units%v want%v", i, dest.name, got, dest.want)
			}
			if got := jtext.Units(event.User); !reflect.DeepEqual(got, row.EventUserUnits) {
				t.Fatalf("sink mutated Event in case%d", i)
			}
		}
	}
}
