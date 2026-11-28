#!/bin/sh
set -eu

cp='/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
work=$(mktemp -d)
if ! java -cp "$cp" org.junit.runner.JUnitCore \
    org.apache.ranger.plugin.policyengine.DirectEvalOracle \
    org.apache.ranger.plugin.policyengine.ScriptBindingsOracle >"$work/junit.log" 2>&1; then
    cat "$work/junit.log" >&2
    exit 1
fi
grep -E '^JSR-223:|^OK \(' "$work/junit.log" >&2
javac -proc:none -cp "$cp" -d "$work" /experiment/RhinoDeclarations.java
java -cp "$work:$cp" RhinoDeclarations /fixtures/requestscripts
