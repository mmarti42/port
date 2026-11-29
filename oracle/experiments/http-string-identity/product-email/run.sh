#!/bin/sh
set -eu
sh /experiment/run.sh
cp /results/decoder-origins.json /results/http-decoder-origins.json
sh /email/run.sh
cp /results/decoder-origins.json /results/userstore-decoder-origins.json
cp /results/http-decoder-origins.json /results/decoder-origins.json
cp='/results/classes:/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
mkdir -p /results/product-classes
javac -encoding UTF-8 -proc:none -cp "$cp" -d /results/product-classes /product/ModelEmailOracle.java /product/EmailLifecycle.java /product/FileUserOrderHttp.java
cp="/results/product-classes:$cp"
java -cp "$cp" ModelEmailOracle /results/product-model.json
cmp /fixtures/email-origins/model.json /results/product-model.json
java --add-opens java.base/java.lang=ALL-UNNAMED -cp "$cp" FileUserOrderHttp /fixtures/file-user-order /results/file-user-order.json /fixtures/file-user-order/java-http.json
for mode in false true; do
    mkdir -p "/results/lifecycle-$mode"
    log="/results/lifecycle-$mode/run.log"
    if ! java --add-opens java.base/java.lang=ALL-UNNAMED -Duser.timezone=UTC -Duser.language=en -Duser.country=US \
        -cp "$cp" EmailLifecycle /fixtures/email-origins "/results/lifecycle-$mode" "$mode" >"$log" 2>&1; then
        tail -60 "$log"
        exit 1
    fi
    grep '^REAL_EMBEDDED_HTTP ' "$log"
done
/verify-product -data /data -results /results -source-manifest /email/expected.json -fixtures /fixtures/email-origins
exec /verify-product -materialized-controls -data /data -results /results -source-manifest /email/expected.json
