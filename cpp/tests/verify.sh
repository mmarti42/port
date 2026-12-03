#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: verify.sh GREENPLUM_PDP GREENPLUM_FIXTURE_DIRECTORY" >&2
    exit 2
fi

classes=$(mktemp -d)
trap 'rm -rf "$classes"' EXIT
classpath='/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
javac -encoding UTF-8 -proc:none -cp "$classpath" -d "$classes" /cpp/tests/*.java
run_utf16() {
    root=/fixtures/apache/requestprocessor
    java -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.Utf16PatternParity /usr/local/bin/ranger-name-mapper-probe \
        "$root/compound_utf16.json" "$root/canonical_units.json" "$root/supplementary_utf16.json"
}
run_graphemes() {
    root=/fixtures/apache/requestprocessor
    java -Xmx384m -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.NameMappingParity /usr/local/bin/ranger-name-mapper-probe --corpus \
        "$root/grapheme_units.json" "$root/grapheme_boundaries.json" "$root/grapheme_groups.json" \
        "$root/grapheme_special_atoms.json" "$root/grapheme_behind.json" "$root/grapheme_deterministic_empty.json" \
        "$root/grapheme_loop_captures.json" "$root/grapheme_loops.json" "$root/grapheme_empty_loops.json" \
        "$root/grapheme_nested.json" "$root/word_boundaries.json"
    run_loop_state
}
run_loop_state() {
    java --add-opens java.base/java.util.regex=ALL-UNNAMED -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.GraphemeLoopStateParity /usr/local/bin/ranger-name-mapper-probe /fixtures/apache/requestprocessor
}
run_names() {
    root=/fixtures/apache/requestprocessor
    java -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.NameMappingParity /usr/local/bin/ranger-name-mapper-probe \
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
for evaluator in "$1" /usr/local/bin/greenplum-compiled-pdp; do
    echo "Comparing $evaluator with the Java PDP"
    java -Duser.timezone=UTC -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.GreenplumParity "$evaluator" "$2" "$classes"
done
if [ "${RANGER_CPP_PARITY_SUITE:-}" = utf16 ]; then
    run_utf16
fi
if [ -z "${RANGER_CPP_PARITY_SUITE:-}" ]; then
    /usr/local/bin/ranger-embed-smoke "$2/greenplum_access.json"
    java -Duser.timezone=UTC -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.ScheduleParity /usr/local/bin/ranger-calendar-probe /fixtures/apache/validityscheduler "$classes"
    for zone in UTC Asia/Kolkata America/Los_Angeles; do
        java -Duser.timezone="$zone" -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
            org.apache.ranger.plugin.policyengine.ScheduleParity /usr/local/bin/ranger-calendar-probe \
            /fixtures/apache/validityscheduler "$classes" --history
    done
    run_names
fi
