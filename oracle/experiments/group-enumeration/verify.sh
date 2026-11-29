#!/bin/sh
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
results=${GROUP_ENUMERATION_RESULTS:-$root/out/group-enumeration-java}
mkdir -p "$results"
cp='/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
printf '%s  %s\n' \
  12dbb224cea124a5d32968722e8eb161c967bf15f3c9a795d1b05592b1147975 /oracle/lib/rhino.jar \
  362d461cd689e73e99734f3915e5a2dc67dd50f60f10098b821d8376733d9305 /oracle/lib/rhino-engine.jar \
  | sha256sum -c -
javac -cp "$cp" -d "$results" "$root/oracle/experiments/group-enumeration/GroupEnumerationOracle.java"
for round in 1 2 3; do
  java --add-opens java.base/java.lang=ALL-UNNAMED -cp "$results:$cp" \
    GroupEnumerationOracle "$root/testdata/greenplum/requestscripts/group-host-controls.json" \
    "$results/controls-$round.json" > "$results/controls-$round.log" 2>&1
  tail -1 "$results/controls-$round.log"
done
cmp "$results/controls-1.json" "$results/controls-2.json"
cmp "$results/controls-1.json" "$results/controls-3.json"
java --add-opens java.base/java.lang=ALL-UNNAMED -cp "$cp" EmbeddedHttpOracle \
  "$root/testdata/greenplum/requestscripts/group-enumeration/http.json" \
  "$root/testdata/greenplum/requestscripts/group-enumeration/policies.json" \
  "$results/http78.json" > "$results/http78.log" 2>&1
tail -1 "$results/http78.log"
(cd "$results" && sha256sum controls-1.json http78.json > observed.sha256)
