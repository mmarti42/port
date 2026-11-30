#!/bin/sh
set -eu
cp='/results/classes:/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar'
run_role_order() {
    mkdir -p /results/product-classes
    javac -encoding UTF-8 -proc:none -cp "$cp" -d /results/product-classes \
        /email/EmailSourceHttpOracle.java /email/EmailSourceProfiles.java /product/RoleUserOrderHttp.java
    java --add-opens java.base/java.lang=ALL-UNNAMED -Duser.timezone=UTC -Duser.language=en -Duser.country=US \
        -cp "/results/product-classes:$cp" RoleUserOrderHttp /fixtures/role-user-order /fixtures/file-user-order \
        /results/role-user-order.json "$@"
}
run_role_readers() {
    mkdir -p /results/product-classes
    javac -encoding UTF-8 -proc:none -cp "$cp" -d /results/product-classes \
        /email/EmailSourceHttpOracle.java /email/EmailSourceProfiles.java /product/RoleDecoderHttp.java
    mode=$1
    for fixture in role-reader role-option; do
        case "$mode" in
            verify) set -- "/fixtures/userstore/$fixture-http.json" ;;
            record) set -- ;;
            *) echo 'expected role-readers [record|verify]' >&2; exit 2 ;;
        esac
        java --add-opens java.base/java.lang=ALL-UNNAMED -Duser.timezone=UTC -Duser.language=en -Duser.country=US \
            -cp "/results/product-classes:$cp" RoleDecoderHttp /fixtures/file-user-order "/fixtures/userstore/$fixture-pair.json" \
            "/results/$fixture-http.json" "$@"
    done
}
if [ "${1:-}" = role-readers ]; then
    run_role_readers "${2:-verify}"
    exit 0
fi
if [ "${1:-}" = role-user-order ]; then
    case "${2:-verify}" in
        record) run_role_order ;;
        verify) run_role_order /fixtures/role-user-order/java-http.json ;;
        *) echo 'expected role-user-order [record|verify]' >&2; exit 2 ;;
    esac
    exit 0
fi
sh /experiment/run.sh
cp /results/decoder-origins.json /results/http-decoder-origins.json
sh /email/run.sh
cp /results/decoder-origins.json /results/userstore-decoder-origins.json
cp /results/http-decoder-origins.json /results/decoder-origins.json
mkdir -p /results/product-classes
javac -encoding UTF-8 -proc:none -cp "$cp" -d /results/product-classes /product/ModelEmailOracle.java /product/EmailLifecycle.java /product/FileUserOrderHttp.java
cp="/results/product-classes:$cp"
java -cp "$cp" ModelEmailOracle /results/product-model.json
cmp /fixtures/email-origins/model.json /results/product-model.json
java --add-opens java.base/java.lang=ALL-UNNAMED -cp "$cp" FileUserOrderHttp /fixtures/file-user-order /results/file-user-order.json /fixtures/file-user-order/java-http.json
run_role_order /fixtures/role-user-order/java-http.json
run_role_readers verify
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
