#!/usr/bin/env bash
set -euo pipefail
properties="$RANGER_SCRIPTS/ranger-admin-install.properties"
sed -i -e 's/^audit_store=.*/audit_store=none/' -e '/^audit_solr_/d' "$properties"
if [[ -f /lab/core-site.xml ]]; then
    sed -i \
      -e 's|^hadoop_conf=.*|hadoop_conf=/lab|' \
      -e 's|^spnego_principal=.*|spnego_principal=HTTP/ranger.pdp.test@PDP.TEST|' \
      -e 's|^spnego_keytab=.*|spnego_keytab=/server-keys/http.keytab|' \
      -e 's|^admin_principal=.*|admin_principal=rangeradmin/ranger.pdp.test@PDP.TEST|' \
      -e 's|^admin_keytab=.*|admin_keytab=/server-keys/admin.keytab|' "$properties"
fi
exec bash "$RANGER_SCRIPTS/ranger.sh"
