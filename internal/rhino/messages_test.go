package rhino

import (
	"encoding/json"
	"os"
	"testing"
)

// The bundle names and texts were recorded by Java with Context.getLocale()
// and the actual pinned JAR. "und" denotes the English root bundle.
func TestMessageLocalesAgainstRhino(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/requestscripts/function-locale-messages/messages.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Bundles  map[string]string
		Messages map[string]map[string]string
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for tag, bundle := range f.Bundles {
		locale, err := ParseMessageLocale(tag)
		if err != nil {
			t.Fatal(err)
		}
		if bundle == "und" {
			bundle = "en"
		}
		for key, id := range map[string]MessageID{"syntax": SyntaxError, "missing": MissingSemicolon} {
			if got := locale.Text(id); got == "" || got != f.Messages[key][bundle] {
				t.Errorf("%s %s: %q, want %q", tag, key, got, f.Messages[key][bundle])
			}
		}
	}
	for _, bad := range []string{"fr_FR", "fr-FR-extra", "-CN", "zh--CN", "fr-FR "} {
		if _, err := ParseMessageLocale(bad); err == nil {
			t.Errorf("accepted malformed profile %q", bad)
		}
	}
}
