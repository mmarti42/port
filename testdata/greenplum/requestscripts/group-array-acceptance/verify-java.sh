#!/bin/sh
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
cp='/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
java --add-opens java.base/java.lang=ALL-UNNAMED -cp "$cp" EmbeddedHttpOracle \
    "$dir/http.json" "$dir/policies.json" "${1:-/results/java-group-array-acceptance.json}"
