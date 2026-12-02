#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: verify.sh GREENPLUM_PDP GREENPLUM_FIXTURE_DIRECTORY" >&2
    exit 2
fi

classes=$(mktemp -d)
trap 'rm -rf "$classes"' EXIT
classpath='/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
javac -encoding UTF-8 -proc:none -cp "$classpath" -d "$classes" /cpp/tests/GreenplumParity.java
java -Duser.timezone=UTC -Duser.language=en -Duser.country=US -cp "$classes:$classpath" \
    org.apache.ranger.plugin.policyengine.GreenplumParity "$1" "$2" "$classes"
