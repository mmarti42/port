package model

import (
	"strings"
	"unicode/utf8"
)

// CallerContextAttribute reports whether the embedded Greenplum path preserves
// a caller's context entry through the stock request processor and enrichers.
// RangerAccessRequestUtil reserves the keys below. The geolocation enricher
// constructs LOCATION_ names from its configurable prefix and file headers.
func CallerContextAttribute(key string) bool {
	if JavaBlank(key) || !utf8.ValidString(key) || strings.ContainsRune(key, utf8.RuneError) ||
		strings.HasPrefix(key, "token:") || strings.HasPrefix(key, "LOCATION_") {
		return false
	}
	switch key {
	case "TAGS", "TAG_OBJECT", "RESOURCE", "REQUESTED_RESOURCES", "USERSTORE",
		"ISANYACCESS", "ALLACCESSTYPES", "IGNOREIFNOTDENIEDACCESSTYPES",
		"ALL_ACCESS_TYPE_RESULTS", "_REQUEST", "ISREQUESTPREPROCESSED", "RESOURCE_ZONE_NAMES",
		"ALLACCESSTYPEGROUPS", "ALL_ACCESS_TYPE_ACL_RESULTS", "_ACL_ENFORCER":
		return false
	}
	return true
}
