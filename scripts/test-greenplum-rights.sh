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
report=$(mktemp)
trap 'rm -f "$report"' EXIT
if ! go test -count=1 -v -run "$suite" "$package" > "$report" 2>&1; then
    cat "$report"
    exit 1
fi
cat "$report"

# A missing restore loop or a skipped subtest would otherwise leave go test green.
awk -v expected=7636 '
    ($2 == "install:" || $2 == "restore:") && $4 == "requests," {
        cases[$2] += $3
        script_denials[$2] += $15
        runs[$2]++
        if ($3 != $5 || $10 != 0 || $12 != 0) failed = 1
    }
    END {
        printf "Greenplum rights: %d/%d on install, %d/%d on restore, %d full HTTP comparisons\n",
            cases["install:"], expected, cases["restore:"], expected, cases["install:"] + cases["restore:"]
        if (failed || cases["install:"] != expected || cases["restore:"] != expected ||
                runs["install:"] != 14 || runs["restore:"] != 14 ||
                script_denials["install:"] != 53 || script_denials["restore:"] != 53) exit 1
    }
' "$report"
