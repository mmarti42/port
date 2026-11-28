#!/bin/sh
set -eu
mkdir -p /results
cp='/experiment/classes:/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
java -cp "$cp" DecodeStringOrigins /experiment/data/http.json /results/decoder-origins.json
for profile in default name-on-none lower upper regex-nomatch regex-identity regex-empty regex-literal email-store; do
    log="/results/java-$profile.log"
    if ! java --add-opens java.base/java.lang=ALL-UNNAMED -Duser.timezone=UTC -Duser.language=en -Duser.country=US \
        -cp "$cp" ProfileReference /experiment/data "$profile" "/results/java-$profile.json" >"$log" 2>&1; then
        cat "$log" >&2
        exit 1
    fi
    grep '^REAL_EMBEDDED_HTTP ' "$log"
done
exec /experiment/verify-native
