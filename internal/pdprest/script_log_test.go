package pdprest

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

func TestRangerScriptLogHTTP(t *testing.T) {
	const dir = "../../testdata/greenplum/requestscripts/ctx-logging"
	original := slog.Default()
	t.Cleanup(func() { slog.SetDefault(original) })
	for _, locale := range []string{"en-US", "fr-FR", "zh-CN"} {
		t.Run(locale, func(t *testing.T) {
			var output bytes.Buffer
			slog.SetDefault(slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
			compareConfiguredEmbeddedHTTP(t, dir, "http.json", 29, false, policystore.Options{RhinoLocale: locale})
			decoder := json.NewDecoder(&output)
			for decoder.More() {
				var record struct{ Logger, Msg string }
				if err := decoder.Decode(&record); err != nil {
					t.Fatal(err)
				}
				if record.Logger == "org.apache.ranger.plugin.policyengine.RangerRequestScriptEvaluator" {
					t.Fatalf("disabled policy wrote a script log entry: %q", record.Msg)
				}
			}
		})
	}
}
