package scriptcheck

import (
	"strings"
	"testing"
)

func TestCountedStringContainersDoNotEscape(t *testing.T) {
	const record = "var record={name:ctx.getUser()};"
	const proto = "var record=Object.create(ctx.getUser());"
	const loop = "var n=0;for each(var item in record)n++;"
	for _, source := range []string{
		record + loop + "record",
		record + loop + "record.name",
		record + loop + "var alias=record;true",
		record + "var n=0;for each(var item in record){n=item};true",
		record + loop + "item",
		record + loop + "Object.keys(record).length===1",
		record + loop + "function get(){return record};true",
		proto + loop + "record.extra=2;true",
		"var record=Object.create(ctx.getUserGroups());" + loop + "true",
		"var record=Object.create(ctx.getRequestContextAttribute('code'));" + loop + "true",
		"var record={entry:ctx.getUserGroups()};" + loop + "true",
		"var record={__iterator__:ctx.getUser()};" + loop + "true",
	} {
		if _, err := New(true).Parse("count-only condition", source, true); err == nil {
			t.Errorf("expected host boundary for %s", source)
		}
	}
	for _, source := range []string{record + loop + "n===1", proto + loop + "n===58"} {
		if _, err := New(true).Parse("condition", source, true); err != nil {
			t.Fatal(err)
		}
		if _, err := New(true).Parse("shared template fragment", source, false); err == nil || !strings.Contains(err.Error(), "convert Java host values") {
			t.Errorf("expected existing template boundary for %s, got %v", source, err)
		}
	}
}
