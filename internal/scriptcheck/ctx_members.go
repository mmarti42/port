package scriptcheck

import (
	"strings"
	"sync"
)

// IsAbsentCtxMember distinguishes absent simple members from real Ranger,
// Java Object and bean members that lack a native implementation. Keep
// explicit Java signature lookups and special JS property names diagnostic.
func IsAbsentCtxMember(name string) bool {
	if name == "" || forbiddenMember(name) || strings.HasPrefix(name, "__") {
		return false
	}
	for i, ch := range name {
		if !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch == '_' || ch == '$' || i > 0 && ch >= '0' && ch <= '9') {
			return false
		}
	}
	return !rangerContextMembers()[name]
}

// Verified with the pinned embedded engine by DirectEvalOracle.
var rangerContextMembers = sync.OnceValue(func() map[string]bool {
	const members = `accessTime accessTypeAny accessTypeDelegatedAdmin action allTagTypes class clientIPAddress
clientType currentTag currentTagType equals evaluateConditionScript evaluateScript expandMacros
getAccessTime getAction getAllTagTypes getAsDate getAttributeNames getAttributeValue
getAttributeValueForAllMatchingTags getClass getClientIPAddress getClientType getCurrentTag
getCurrentTagType getRequestContextAttribute getRequestData getResource getResourceZone
getResourceZones getResult getSessionId getTagAttributeAsDate getTagAttributes
getTagAttributesForAllMatchingTags getUser getUserGroups getUserRoles hasAnyTag
hasGroupAttributeReference hasTag hasTagAttr hasUgAttr hasUserAttr hasUserAttributeReference
hasUserGroupAttributeReference hashCode inAnyGroup inAnyRole init isAccessTimeAfter
isAccessTimeBefore isAccessTimeBetween isAccessTypeAny isAccessTypeDelegatedAdmin
isAccessedAfter isAccessedBefore isInAnyGroup isInAnyRole isInGroup isInRole logDebug logError
logFatal logInfo logWarn needsJsonCtxEnabled notify notifyAll requestData resource resourceZone
resourceZones result sessionId setResult tagAttr tagAttrCsv tagAttrCsvQ tagAttrNames
tagAttrNamesCsv tagAttrNamesCsvQ tagAttrNamesQ tagAttrQ tagNames tagNamesCsv tagNamesCsvQ
tagNamesQ toString ugAttr ugAttrCsv ugAttrCsvQ ugAttrNames ugAttrNamesCsv ugAttrNamesCsvQ
ugAttrNamesQ ugAttrQ ugNames ugNamesCsv ugNamesCsvQ ugNamesQ urNames urNamesCsv urNamesCsvQ
urNamesQ user userAttr userAttrNames userAttrNamesCsv userAttrNamesCsvQ userAttrNamesQ
userAttrQ userGroups userRoles wait`
	result := make(map[string]bool)
	for _, key := range strings.Fields(members) {
		result[key] = true
	}
	return result
})
