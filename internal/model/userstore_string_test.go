package model

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestUserStoreScriptValue(t *testing.T) {
	previous := time.Local
	time.Local = time.UTC
	defer func() { time.Local = previous }()
	var tests []struct {
		Name     string
		Store    json.RawMessage
		Expected string
	}
	data, err := os.ReadFile("../../testdata/greenplum/userstore/display.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &tests); err != nil {
		t.Fatal(err)
	}
	for _, row := range tests {
		doc, err := ParseRangerUserStore(row.Store)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			actual := JavaValueString(doc)
			if actual != row.Expected {
				t.Fatalf("%s pass %d\nJava %s\nGo   %s", row.Name, i, row.Expected, actual)
			}
			if strings.Contains(actual, "secret") || strings.Contains(actual, "never-render") {
				t.Fatal("rendered attribute values")
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			doc, err = ParseRangerUserStore(raw)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	var missing *RangerUserStore
	if got := JavaValueString(missing); got != "null" {
		t.Fatalf("nil value = %q", got)
	}
	when := time.Date(2025, 2, 1, 0, 0, 0, 123000000, time.UTC)
	doc := NewRetrievedUserStore(when, map[string]map[string]string{"z": {"classified": "top-secret"}, "a": {}})
	got := JavaValueString(doc)
	if !strings.Contains(got, "userStoreVersion=1738368000123, userStoreUpdateTime=Sat Feb 01 00:00:00 UTC 2025, users={a z }") {
		t.Fatal(got)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cached, err := ParseRangerUserStore(raw)
	if err != nil || JavaValueString(cached) != got {
		t.Fatalf("cache round trip: %s %v", JavaValueString(cached), err)
	}
}
