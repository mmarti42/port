#!/bin/sh
set -eu

package=./internal/pdprest
suite='^TestGreenplum(ObjectRightsHTTP|SingleObjectGrantsHTTP|AcceptanceInteractions|PriorityExceptions|ResourceSets|BatchGrants|PolicyOrder)$'
# go test -run can exit successfully when a test name disappears.
listed=$(go test -list "$suite" "$package")
count=$(printf '%s\n' "$listed" | awk '/^TestGreenplum/ { n++ } END { print n+0 }')
if [ "$count" != 7 ]; then
    printf 'Expected 7 Greenplum rights suites, found %s\n%s\n' "$count" "$listed" >&2
    exit 1
fi
export GP6_STRICT_ACCEPTANCE=1
exec go test -count=1 -v -run "$suite" "$package"
