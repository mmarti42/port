#!/bin/sh
set -eu
workspace=$(mktemp -d "${1:-/results}/followup-XXXXXX")
cp='/oracle/service-def-regression:/oracle/lib/*'
probe() { java -cp "$cp" RegressionProbe "$@"; }
fail() { echo "REGRESSION_FAIL $*" >&2; exit 1; }
reject() {
    log=$1
    shift
    if "$@" >"$log" 2>&1; then fail "unexpected success: $*"; fi
}
root="$workspace/output"
verify-service-def /input/seed-servicedef.json /input/seed-rights.json "$root" >"$workspace/initial.log" 2>&1
accepted=$(probe pointer "$root")
old_manifest=$(sha256sum "$accepted/SHA256SUMS")

cp -R "$accepted" "$workspace/cropped"
probe crop "$workspace/cropped"
probe rehash "$workspace/cropped"
reject "$workspace/cropped.log" servicedef-corpus -verify "$workspace/cropped"
grep -q 'incomplete generated coverage' "$workspace/cropped.log" || fail 'crop did not fail for coverage'

cp -R "$accepted" "$workspace/big-number"
probe big-number "$workspace/big-number"
probe rehash "$workspace/big-number"
reject "$workspace/big-number.log" servicedef-corpus -verify "$workspace/big-number"
grep -q 'policies/roles differ' "$workspace/big-number.log" || fail 'edited version escaped source binding'

cp -R "$accepted" "$workspace/forged-reference"
probe forge-reference "$workspace/forged-reference"
probe rehash "$workspace/forged-reference"
reject "$workspace/forged-reference.log" servicedef-corpus -verify "$workspace/forged-reference"
grep -q 'fresh genuine Ranger reference' "$workspace/forged-reference.log" || fail 'forged Java node escaped fresh reference'

cp -R "$accepted" "$workspace/wrong-policy"
probe wrong-policy "$workspace/wrong-policy"
engine_cp='/oracle/classes:/oracle/resources:/oracle/extra:/oracle/delta-resources:/oracle/lib/*:/oracle/jupiter.jar'
projector=org.apache.ranger.plugin.policyengine.ObjectRightsHttpCorpus
java -cp "$engine_cp" "$projector" render "$workspace/wrong-policy/source.json" "$workspace/wrong-policy"
java --add-opens java.base/java.lang=ALL-UNNAMED -cp "/oracle/pdp/classes:/oracle/pdp/lib/*:$engine_cp" EmbeddedHttpOracle \
    "$workspace/wrong-policy/http.json" "$workspace/wrong-policy/policies.json" "$workspace/wrong-policy/java-observations.json" >"$workspace/wrong-policy-java.log" 2>&1
java -cp "$engine_cp" "$projector" freeze "$workspace/wrong-policy/source.json" "$workspace/wrong-policy" "$workspace/wrong-policy/java-observations.json"
probe assert-alternative "$workspace/wrong-policy"
probe rehash "$workspace/wrong-policy"
reject "$workspace/wrong-policy.log" servicedef-corpus -verify "$workspace/wrong-policy"
grep -q 'plan/source differs' "$workspace/wrong-policy.log" || fail 'non-generated alternative grant escaped binding'

printf '{}\n' >"$workspace/invalid.json"
reject "$workspace/failed-repeat.log" verify-service-def "$workspace/invalid.json" - "$root"
test ! -e "$root/ACCEPTED.json" || fail 'stale current acceptance'
test ! -e "$root/SHA256SUMS" || fail 'stale flat manifest'
test ! -e "$root/go-replay.json" || fail 'stale flat Go report'
grep -q '"state": "failed"' "$root/STATUS.json" || fail 'failed status absent'
test "$(sha256sum "$accepted/SHA256SUMS")" = "$old_manifest" || fail 'historical manifest changed'
(cd "$accepted" && sha256sum -c SHA256SUMS) >"$workspace/history-check.log"
servicedef-corpus -verify "$accepted" >"$workspace/history-verify.log" 2>&1

verify-service-def /input/seed-servicedef.json /input/seed-rights.json "$root" >"$workspace/retry.log" 2>&1
retry=$(probe pointer "$root")
test "$retry" != "$accepted" || fail 'retry reused previous generation'
servicedef-corpus -verify "$root" >"$workspace/current-verify.log" 2>&1

concurrent="$workspace/concurrent"
verify-service-def /input/seed-servicedef.json /input/seed-rights.json "$concurrent" >"$workspace/concurrent-first.log" 2>&1 &
first=$!
for n in $(seq 1 100); do test -d "$concurrent/.run-lock" && break; sleep 0.05; done
test -d "$concurrent/.run-lock" || fail 'first concurrent run did not acquire lock'
reject "$workspace/concurrent-second.log" verify-service-def /input/seed-servicedef.json /input/seed-rights.json "$concurrent"
grep -q 'output is busy' "$workspace/concurrent-second.log" || fail 'concurrent attempt not rejected by lock'
wait "$first"
test -f "$concurrent/ACCEPTED.json" || fail 'first concurrent run lost acceptance'

verify-service-def /input/branched-servicedef.json - "$workspace/branched" >"$workspace/branched.log" 2>&1
probe wrapper /input/seed-servicedef.json "$workspace/wrapper.json"
verify-service-def "$workspace/wrapper.json" /input/seed-rights.json "$workspace/wrapper-output" >"$workspace/wrapper.log" 2>&1
wrapper_run=$(probe pointer "$workspace/wrapper-output")
if grep -R -q 'INNOCUOUS_SENTINEL' "$wrapper_run"; then fail 'working wrapper payload leaked into results'; fi
servicedef-corpus -verify "$workspace/wrapper-output" >"$workspace/wrapper-verify.log" 2>&1
echo "SERVICEDEF_REGRESSION_PASS $workspace: stale repeat, crop, >2^53 edit, forged Java, actual alternate grant, history, retry, concurrency, branched, wrapper projection"
