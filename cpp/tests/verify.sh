#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: verify.sh PROBE_DIRECTORY GREENPLUM_FIXTURE_DIRECTORY" >&2
    exit 2
fi

classes=$(mktemp -d)
trap 'rm -rf "$classes"' EXIT
test_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bin_dir=$(CDPATH= cd -- "$1" && pwd)
fixtures=$(CDPATH= cd -- "$2" && pwd)
apache="$fixtures/../apache"
repo=$(CDPATH= cd -- "$test_dir/../.." && pwd)
oracle_home=${RANGER_ORACLE_HOME:-/oracle}
oracle_src=$oracle_home
if [ -f "$repo/cpp/CMakeLists.txt" ]; then
    oracle_src="$repo/oracle"
    (cd "$apache" && sha256sum -c "$oracle_src/upstream-fixtures.sha256" >/dev/null)
    (cd "$repo/internal/tzdb" && printf '%s\n' '39092b86ce0712bea1515594df2e94a67eb17b22bc9e1fdbc19a9e02a45dd17e  zoneinfo.zip' | sha256sum -c -)
    TZDIR="$classes/zoneinfo"
    python3 -m zipfile -e "$repo/internal/tzdb/zoneinfo.zip" "$TZDIR"
    export TZDIR
fi

if [ -n "${RANGER_ADMIN_LIB:-}" ]; then
    if [ ! -f "$RANGER_ADMIN_LIB/ranger-plugins-common-2.9.0.jar" ]; then
        echo "RANGER_ADMIN_LIB must point to the WEB-INF/lib directory of Apache Ranger Admin 2.9.0" >&2
        exit 2
    fi
    deps=${RANGER_PARITY_LIB:?Set RANGER_PARITY_LIB to the directory containing the four test JARs listed in cpp/tests/README.md}
    (cd "$deps" && sha256sum -c "$test_dir/java-test-libs.sha256")
    classpath="$RANGER_ADMIN_LIB/*:$deps/*:$oracle_src"
    (cd "$oracle_src" && printf '%s\n' \
        '837d01a58e88dd126622aa9ab64909fda31b0ff42db945ce8d4e9d4437756b09  TestPolicyEngine.java' \
        '8fffe4760b9f6380126e94b5fa46521e23ebaba8e5c48f0c308bbe3bd58443d0  condition/RangerSimpleMatcher.java' | sha256sum -c -)
    javac -encoding UTF-8 -proc:none -cp "$classpath" -d "$classes" \
        "$oracle_src/TestPolicyEngine.java" "$oracle_src/condition/RangerSimpleMatcher.java" \
        "$oracle_src/requestprocessor/CompoundUTF16Oracle.java" "$oracle_src/requestprocessor/GraphemeLoopStateOracle.java"
else
    if [ ! -d "$oracle_home/classes" ] || [ ! -d "$oracle_home/lib" ]; then
        echo "Set RANGER_ORACLE_HOME to a prepared Java oracle, or set RANGER_ADMIN_LIB and RANGER_PARITY_LIB (see cpp/tests/README.md)" >&2
        exit 2
    fi
    classpath="$oracle_home/classes:$oracle_home/resources:$oracle_home/lib/*:$oracle_home/jupiter.jar"
fi
classpath="$classpath:$test_dir"
javac -encoding UTF-8 -proc:none -cp "$classes:$classpath" -d "$classes" \
    "$oracle_src/condition/ScheduleCalendarOracle.java" "$test_dir"/*.java
root="$apache/requestprocessor"
name_probe="$bin_dir/ranger-name-mapper-probe"
export TZ=UTC
run_utf16() {
    java -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.Utf16PatternParity "$name_probe" \
        "$root/compound_utf16.json" "$root/canonical_units.json" "$root/supplementary_utf16.json"
}
run_graphemes() {
    java -Xmx384m -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.NameMappingParity "$name_probe" --corpus \
        "$root/grapheme_units.json" "$root/grapheme_boundaries.json" "$root/grapheme_groups.json" \
        "$root/grapheme_special_atoms.json" "$root/grapheme_behind.json" "$root/grapheme_deterministic_empty.json" \
        "$root/grapheme_loop_captures.json" "$root/grapheme_loops.json" "$root/grapheme_empty_loops.json" \
        "$root/grapheme_nested.json" "$root/word_boundaries.json"
    run_loop_state
}
run_loop_state() {
    java --add-opens java.base/java.util.regex=ALL-UNNAMED -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.GraphemeLoopStateParity "$name_probe" "$root"
}
run_names() {
    java -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.NameMappingParity "$name_probe" \
        "$root/preprocess.json" "$root/patterns_generated.json.gz" "$root/graphemes.json.gz" "$root/backreferences.json.gz" \
        "$root/lookbehind_cases.json.gz" "$root/lookbehind_windows.json" "$root/lookbehind_overflow.json" \
        "$root/empty_assertions.json.gz" "$root/canonical_cases.json.gz" "$root/surrogates.json.gz"
    run_utf16
    run_graphemes
}
if [ "${RANGER_CPP_PARITY_SUITE:-}" = loop-state ]; then
    run_loop_state
    exit
fi
if [ "${RANGER_CPP_PARITY_SUITE:-}" = graphemes ]; then
    run_graphemes
    exit
fi
if [ "${RANGER_CPP_PARITY_SUITE:-}" = names ]; then
    run_names
    exit
fi
for compiled in 0 1; do
    echo "Comparing ranger-engine-probe with the Java PDP (RANGER_TEST_COMPILED=$compiled)"
    RANGER_TEST_COMPILED=$compiled java -Duser.timezone=UTC -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.GreenplumParity "$bin_dir/ranger-engine-probe" "$fixtures" "$classes"
done
if [ "${RANGER_CPP_PARITY_SUITE:-}" = utf16 ]; then
    run_utf16
fi
if [ -z "${RANGER_CPP_PARITY_SUITE:-}" ]; then
    "$bin_dir/ranger-embed-smoke" "$fixtures/greenplum_access.json"
    java -Duser.timezone=UTC -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.ScheduleParity "$bin_dir/ranger-calendar-probe" "$apache/validityscheduler" "$classes"
    for zone in UTC Asia/Kolkata America/Los_Angeles; do
        java -Duser.timezone="$zone" -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
            org.apache.ranger.plugin.policyengine.ScheduleParity "$bin_dir/ranger-calendar-probe" \
            "$apache/validityscheduler" "$classes" --history
    done
    run_names
fi
