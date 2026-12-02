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
run_names() {
    root=/fixtures/apache/requestprocessor
    java -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
        org.apache.ranger.plugin.policyengine.NameMappingParity /usr/local/bin/ranger-name-mapper-probe \
        "$root/preprocess.json" "$root/patterns_generated.json.gz" "$root/graphemes.json.gz" "$root/backreferences.json.gz" \
        "$root/lookbehind_cases.json.gz"
}
if [ "${RANGER_CPP_PARITY_SUITE:-}" = names ]; then
    run_names
    exit
fi
java -Duser.timezone=UTC -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
    org.apache.ranger.plugin.policyengine.GreenplumParity "$1" "$2" "$classes"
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
