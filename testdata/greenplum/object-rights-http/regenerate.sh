#!/bin/sh
set -eu
export_dir=${1:?specify an output directory}
shift
if [ "$#" -gt 1 ]; then echo 'expected an optional isolated or implied profile' >&2; exit 2; fi
engine_cp='/oracle/classes:/oracle/resources:/oracle/extra:/oracle/delta-resources:/oracle/lib/*:/oracle/jupiter.jar'
http_cp="/oracle/pdp/classes:/oracle/pdp/lib/*:$engine_cp"
projector=org.apache.ranger.plugin.policyengine.ObjectRightsHttpCorpus
source=/results/generated/greenplum_generated_object_rights.json
observed=/results/java-object-rights-http.json

java -Duser.timezone=UTC -cp "$engine_cp" org.junit.runner.JUnitCore org.apache.ranger.plugin.policyengine.GeneratedCorpus
java -cp "$engine_cp" "$projector" render "$source" "$export_dir" "$@"
java --add-opens java.base/java.lang=ALL-UNNAMED -cp "$http_cp" EmbeddedHttpOracle \
    "$export_dir/http.json" "$export_dir/policies.json" "$observed"
java -cp "$engine_cp" "$projector" freeze "$source" "$export_dir" "$observed" "$@"
