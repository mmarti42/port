package pdprest

import (
	"testing"

	"github.com/mmarti42/port/internal/policystore"
)

func TestFunctionMessageLocaleHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/requestscripts/function-locale-messages"
	for _, locale := range []string{"en-US", "fr-FR", "zh-CN"} {
		t.Run(locale, func(t *testing.T) {
			compareConfiguredEmbeddedHTTP(t, root, "http."+locale+".json.gz", 11, false, policystore.Options{RhinoLocale: locale})
		})
	}
}
