#!/bin/sh
set -eu
mkdir -p /results/classes
(cd /email && sha256sum -c inputs.sha256)
awk 'NF { if (NF != 5 || seen[$1]++) bad=1; n++ } END { if (bad || n != 15) exit 1 }' /email/profiles.txt
cp='/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
javac -encoding UTF-8 -proc:none -cp "$cp" -d /results/classes /email/EmailSourceHttpOracle.java /email/EmailSourceProfiles.java /email/EmailDecoderOrigins.java
cp="/results/classes:$cp"
while read -r id mode dedup prior restore; do
    [ -n "$id" ] || continue
    mkdir -p "/results/$id"
    log="/results/$id/run.log"
    if ! java --add-opens java.base/java.lang=ALL-UNNAMED -Duser.timezone=UTC -Duser.language=en -Duser.country=US \
        -cp "$cp" EmailSourceProfiles /data "/results/$id" "$mode" "$dedup" "$prior" "$restore" /email/expected.json >"$log" 2>&1; then
        tail -60 "$log"
        exit 1
    fi
    grep '^EMAIL_SOURCE_VERIFIED ' "$log"
done </email/profiles.txt
java -cp "$cp" EmailDecoderOrigins /results /email/expected.json
printf '%s\n' 'EMAIL_SOURCE_MATRIX 315 full HTTP responses and 16 decoder/cache observations verified'
