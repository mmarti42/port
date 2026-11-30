package jtext

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"unicode/utf8"
)

func TestJavaUTF16CodeUnits(t *testing.T) {
	for n := 0; n <= 0xffff; n++ {
		for _, units := range [][]uint16{{uint16(n)}, {0xd800, uint16(n), 0xdc00}, {0xfdd0, uint16(n), 0xfdd0}, {0xd801, 0xd800, uint16(n), 0xdc00, 0xdc01}} {
			s := FromUnits(units)
			if !Valid(s) || !slices.Equal(Units(s), units) || Unshield(Shield(s)) != s {
				t.Fatalf("UTF-16 %x", units)
			}
			raw, err := Quote(s)
			if err != nil || !json.Valid(raw) || !utf8.Valid(raw) {
				t.Fatal(units, raw, err)
			}
			got, err := Unquote(raw)
			if err != nil || s != got {
				t.Fatal(units, raw, err)
			}
		}
	}
}
func TestNilRawObjectValue(t *testing.T) {
	raw, err := json.Marshal(RawObject{"unassigned": nil})
	if err != nil || string(raw) != `{"unassigned":null}` {
		t.Fatalf("nil value encoded as %s: %v", raw, err)
	}
}

func TestJavaJSONProjection(t *testing.T) {
	for _, raw := range []string{`{"\ud800":"\ud801","�":"😀","\udbff\udfff":["\\ud801","\ufdd0\ue000","\ufdd0\ufdd0","\udc00","\/","\n"]}`, `["\uD800\ud801\udc00","\uD800\uDC00\uDC01"]`} {
		safe, err := ShieldJSON([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		var a any
		if err = json.Unmarshal(safe, &a); err != nil {
			t.Fatal(err)
		}
		ordinary, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := UnshieldJSON(ordinary)
		if err != nil {
			t.Fatal(err)
		}
		check, err := ShieldJSON(wire)
		if err != nil {
			t.Fatal(err)
		}
		var b any
		if err = json.Unmarshal(check, &b); err != nil {
			t.Fatal(err)
		}
		braw, _ := json.Marshal(b)
		if !bytes.Equal(ordinary, braw) {
			t.Fatal(raw, string(wire))
		}
	}
	for _, invalid := range []string{"\xff", "\xed\xa0\x80\xed\xb0\x80", "\xed\xa0", "\x80"} {
		if Valid(invalid) {
			t.Fatalf("noncanonical Java string %x", invalid)
		}
		if _, err := Quote(invalid); err == nil {
			t.Fatalf("unrepresentable bytes %x", invalid)
		}
	}
}
