#!/bin/sh
# Run in the disposable Compose kerberos-test container.
set -eu
umask 077
RANGER_TEST_KDC=$(mktemp -d)
export RANGER_TEST_KDC
export KRB5_CONFIG="$RANGER_TEST_KDC/krb5.conf"
export KRB5_KDC_PROFILE="$RANGER_TEST_KDC/kdc.conf"
cat > "$KRB5_CONFIG" <<'KRB'
[libdefaults]
 default_realm = PDP.TEST
 dns_lookup_kdc = false
 rdns = false
[realms]
 PDP.TEST = {
  kdc = 127.0.0.1:61088
 }
KRB
cat > "$KRB5_KDC_PROFILE" <<KDC
[kdcdefaults]
 kdc_ports = 61088
 kdc_tcp_ports = 61088
[realms]
 PDP.TEST = {
  database_name = $RANGER_TEST_KDC/principal
  key_stash_file = $RANGER_TEST_KDC/stash
 }
KDC
kdb5_util create -s -P "$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')" >/dev/null
for pair in 'ranger-agent agent' 'HTTP/ranger.pdp.test http'; do
    set -- $pair
    kadmin.local -q "addprinc -randkey $1" >/dev/null
    kadmin.local -q "ktadd -k $RANGER_TEST_KDC/$2.keytab $1" >/dev/null
done
krb5kdc -n >"$RANGER_TEST_KDC/kdc.log" 2>&1 &
kdc_pid=$!
trap 'kill "$kdc_pid" 2>/dev/null || true' EXIT
export KRB5CCNAME="FILE:$RANGER_TEST_KDC/ccache"
for i in 1 2 3 4 5; do
    if kinit -k -t "$RANGER_TEST_KDC/agent.keytab" ranger-agent@PDP.TEST 2>"$RANGER_TEST_KDC/kinit.log"; then break; fi
    sleep 1
done
klist -s || { cat "$RANGER_TEST_KDC/kinit.log"; exit 1; }
CGO_ENABLED=1 go test -tags mitgss -v -count=1 -run TestMITKDC ./internal/adminclient ./internal/pdprest
