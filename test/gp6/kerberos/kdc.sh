#!/usr/bin/env bash
set -euo pipefail
umask 077
export KRB5_KDC_PROFILE=/run/kdc/kdc.conf
cat > "$KRB5_KDC_PROFILE" <<'EOF'
[realms]
 PDP.TEST = {
  database_name = /run/kdc/principal
  key_stash_file = /run/kdc/stash
 }
[logging]
 kdc = STDERR
EOF
kdb5_util create -s -P "$(openssl rand -hex 32)" >/dev/null
for principal in gp-publisher gp-untrusted HTTP/ranger.pdp.test rangeradmin/ranger.pdp.test; do
    kadmin.local -q "addprinc -randkey $principal" >/dev/null
done
# The short-lived plugin ticket exercises automatic reacquisition in the publisher.
kadmin.local -q 'modprinc -maxlife "90 seconds" gp-publisher' >/dev/null
for item in 'gp-publisher plugin client' 'gp-untrusted plugin client' \
            'HTTP/ranger.pdp.test http server' 'rangeradmin/ranger.pdp.test admin server'; do
    read -r principal keytab scope <<< "$item"
    kadmin.local -q "ktadd -k /run/kdc/$keytab.keytab $principal" >/dev/null
    install -o 1001 -g 1001 -m 0400 "/run/kdc/$keytab.keytab" "/$scope-keys/$keytab.keytab"
done
if [[ -d /kafka-keys ]]; then
    kadmin.local -q 'addprinc -randkey gp-audit' >/dev/null
    kadmin.local -q 'ktadd -k /run/kdc/audit.keytab gp-audit' >/dev/null
    install -o 1001 -g 1001 -m 0400 /run/kdc/audit.keytab /client-keys/audit.keytab
    kadmin.local -q 'addprinc -randkey kafka/kafka.pdp.test' >/dev/null
    kadmin.local -q 'ktadd -k /run/kdc/kafka.keytab kafka/kafka.pdp.test' >/dev/null
    install -o 1000 -g 1000 -m 0400 /run/kdc/kafka.keytab /kafka-keys/kafka.keytab
fi
exec krb5kdc -n
