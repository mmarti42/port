#!/bin/sh
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
output=${GROUP_ORDINARY_RESULTS:-$root/out/group-ordinary-java}
mkdir -p "$output"
cp='/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
javac -cp "$cp" -d "$output" "$root/oracle/experiments/group-enumeration/GroupLoopInventory.java"
java --add-opens java.base/java.lang=ALL-UNNAMED -cp "$output:$cp" GroupLoopInventory \
    "$root/testdata/greenplum/requestscripts/group-ordinary/profiles.json" "$output/inventory.json"
cmp "$root/testdata/greenplum/requestscripts/group-ordinary/inventory.json" "$output/inventory.json"
sh "$root/testdata/greenplum/requestscripts/group-ordinary/verify-java.sh" "$output/http429.json"
