package pdprest

import "testing"

func TestCompoundUTF16PrincipalHTTP(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/compound_utf16", "http.json", 24)
}

func TestGraphemeUTF16PrincipalHTTP(t *testing.T) {
	checkEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/grapheme_units", "http.json", 24)
}
