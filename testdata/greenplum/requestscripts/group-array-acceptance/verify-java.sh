#!/bin/sh
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
cp='/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
output=${1:-/results/java-group-array-acceptance.json}
verify() {
    java --add-opens java.base/java.lang=ALL-UNNAMED -cp "$cp" EmbeddedHttpOracle \
        "$dir/$1.json" "$dir/$2.json" "$3"
}
verify http policies "$output"
verify shape shape-policies "${output%.json}-shape.json"
for suite in ordered mapped merged; do
    verify "$suite" order-policies "${output%.json}-$suite.json"
done
