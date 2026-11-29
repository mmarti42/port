#!/bin/sh
set -eu

suites='^Test(Greenplum(GroupHostControls|GroupHostValues|StringRoleEnumeration|OrdinaryGroupIteration|GroupEnumeration)|GroupArray(Acceptance|Shape))$'
set -- ./internal/policystore ./internal/pdprest
listed=$(go test -list "$suites" "$@")
count=$(printf '%s\n' "$listed" | awk '/^Test/ {seen[$0]=1} END {for (name in seen) n++; print n+0}')
if [ "$count" != 7 ]; then
    printf 'Expected 7 Greenplum group suites, found %s\n%s\n' "$count" "$listed" >&2
    exit 1
fi
export GP6_STRICT_ACCEPTANCE=1
exec go test -count=1 -v -run "$suites" "$@"
