package pdprest

import "testing"

func TestCompoundUTF16PrincipalHTTP(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/compound_utf16", "http.json", 24)
}

func TestGraphemeUTF16PrincipalHTTP(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/grapheme_units", "http.json", 24)
}

func TestCanonicalUTF16PrincipalHTTP(t *testing.T) {
	for _, profile := range []string{"codepoint", "unit"} {
		t.Run(profile, func(t *testing.T) {
			checkEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/canonical_units", profile+"-http.json", 32)
		})
	}
}

func TestGraphemeLookbehindPrincipalHTTP(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/grapheme_behind", "http.json", 44)
}

func TestWrappedLookbehindPrincipalHTTP(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/lookbehind_overflow", "http.json", 60)
}

func TestWrappedLookbehindWindowHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/lookbehind_windows", "http.json", 36, false)
}
