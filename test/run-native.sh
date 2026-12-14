#!/bin/sh
# Native Linux checks. Only the explicit GP6 modes open SQL connections.
set -eu

usage() {
    cat <<'EOF'
Usage:
  test/run-native.sh [--runtime] [--java]
  test/run-native.sh --module RELEASE_DIRECTORY
  test/run-native.sh --gp6 ROLE SCHEMA TABLE DENY_POLICY_ID
  test/run-native.sh --gp6-faults

Default    Build the C++ engine and run the JSON and compiled policy tests.
--runtime  Also test the DSM image ABI and HTTP client using a loopback server.
--java     Also compare with Java using RANGER_ADMIN_LIB and RANGER_PARITY_LIB.
--module   Check the single release library, its exports and dependencies.
--gp6      Run only the SQL PERMIT/DENY test on an existing GP6 coordinator.
--gp6-faults  Run only the refresh failure tests on a dedicated local GP6
              configured for the stub. See test/gp6/native-test.md first.

BUILD_DIR defaults to out/pdp in the checkout. CMAKE_BUILD_PARALLEL_LEVEL
defaults to 2. GP6 connections use the standard libpq environment (PG*).
EOF
}

fail() {
    echo "run-native: $*" >&2
    exit 2
}

need() {
    command -v "$1" >/dev/null 2>&1 || fail "$1 is required for this mode"
}

tests=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case ${1:-} in
    -h|--help) usage; exit 0 ;;
    --module)
        [ "$#" -eq 2 ] || fail "expected --module RELEASE_DIRECTORY"
        need readelf
        need nm
        CDPATH= cd -- "$2"
        libraries=$(find . -type f \( -name '*.so' -o -name '*.a' \))
        [ "$libraries" = ./sdp_authz.so ] || fail "expected only sdp_authz.so in $PWD, found: $libraries"
        dynamic=$(readelf -d ./sdp_authz.so)
        if printf '%s\n' "$dynamic" | grep -E 'lib(rdkafka|kafka|quickjs|duktape|mozjs|javascriptcore|v8|jvm)'; then
            fail "unexpected runtime dependency"
        fi
        symbols=$(nm -D --defined-only --format=posix ./sdp_authz.so)
        actual=$(printf '%s\n' "$symbols" | awk '{print $1}' | LC_ALL=C sort)
        expected=$(printf '%s\n' Pg_magic_func _PG_init sdp_authz_check_v2 sdp_authz_worker_main)
        [ "$actual" = "$expected" ] || fail "unexpected release exports: $actual"
        echo "PASS sdp_authz.so release exports and dependencies"
        exit 0
        ;;
    --gp6)
        [ "$#" -eq 5 ] || fail "expected --gp6 ROLE SCHEMA TABLE DENY_POLICY_ID"
        [ -n "$2" ] && [ -n "$3" ] && [ -n "$4" ] || fail "empty role, schema or table"
        case $5 in ''|*[!0-9]*) fail "DENY_POLICY_ID must be numeric" ;; esac
        need psql
        exec psql -X -v ON_ERROR_STOP=1 -v "test_role=$2" -v "test_schema=$3" \
            -v "test_table=$4" -v "deny_policy_id=$5" -f "$tests/gp6/verify-access.sql"
        ;;
    --gp6-faults)
        [ "$#" -eq 1 ] || fail "--gp6-faults runs separately"
        need psql
        need python3
        exec python3 -E -B "$tests/gp6/refresh_fault_test.py"
        ;;
esac

runtime=OFF
java=no
for arg in "$@"; do
    case $arg in
        --runtime) runtime=ON ;;
        --java) java=yes ;;
        *) usage >&2; fail "unknown option or incompatible modes: $arg" ;;
    esac
done

need cmake
need ctest
need python3
if [ "$java" = yes ]; then
    [ -n "${RANGER_ADMIN_LIB:-}" ] && [ -n "${RANGER_PARITY_LIB:-}" ] ||
        fail "set RANGER_ADMIN_LIB and RANGER_PARITY_LIB (see test/pdp/README.md)"
    need java
    need javac
    need sha256sum
fi

build=${BUILD_DIR:-"$tests/../out/pdp"}
jobs=${CMAKE_BUILD_PARALLEL_LEVEL:-2}
echo "Building native tests in $build (runtime=$runtime)"
cmake -S "$tests/pdp" -B "$build" -DCMAKE_BUILD_TYPE=Release -DSDP_AUTHZ_WITH_RUNTIME="$runtime"
cmake --build "$build" --parallel "$jobs"
(
    CDPATH= cd -- "$build"
    ctest -N | grep -Eq 'Total Tests: [1-9]' || fail "no tests registered in $PWD"
    ctest --output-on-failure
)
if [ "$java" = yes ]; then
    sh "$tests/pdp/verify.sh" "$build"
fi
