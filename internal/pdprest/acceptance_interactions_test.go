package pdprest

import "testing"

func TestGreenplumAcceptanceInteractions(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/acceptance-interactions", "http.json.gz", 800, false)
}

func TestGreenplumPriorityExceptions(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/priority-exceptions", "http.json.gz", 544, false)
}

func TestGreenplumResourceSets(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/resource-sets", "http.json.gz", 2304, false)
}

func TestGreenplumLongPolicyNumbers(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/resource-sets/long-policy-numbers", "http.json.gz", 30, false)
}

func TestContextAttributeStringIdentity(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/context-attribute-values", "http.json.gz", 108, false)
}

func TestHostStringEqualsHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/host-string-equals", "http.json.gz", 2176, false)
}

func TestLocalJSMethodsHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/local-js-methods", "http.json.gz", 72, false)
}

func TestClosedFunctionLiteralsHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/closed-function-literals", "http.json.gz", 114, false)
}

func TestClosedFunctionValuesHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/closed-function-values", "http.json.gz", 37, false)
}

func TestClosedFunctionObjectsHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/closed-function-objects", "http.json.gz", 46, false)
}

func TestStaticFunctionSourcesHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/static-function-sources", "http.json.gz", 44, false)
}

func TestFiniteFunctionSourcesHTTP(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestscripts/finite-function-sources", "http.json.gz", 72, false)
}

func TestSupplementaryPrincipalMapping(t *testing.T) {
	compareEmbeddedHTTP(t, "../../testdata/greenplum/requestprocessor/supplementary", "http.json", 36, false)
}
