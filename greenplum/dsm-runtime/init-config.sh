#!/usr/bin/env bash
set -Eeuo pipefail
python3 - "${GREENPLUM_DATA_DIRECTORY}/master/${GREENPLUM_SEG_PREFIX}-1/postgresql.conf" <<'PY'
import os
import sys

settings = {
    "sdp_authz.ranger_url": os.environ["GP_DSM_RANGER_URL"],
    "sdp_authz.ranger_auth": os.environ.get("GP_DSM_RANGER_AUTH", "basic"),
    "sdp_authz.ranger_user": os.environ.get("GP_DSM_RANGER_USER", ""),
    "sdp_authz.ranger_password": os.environ.get("GP_DSM_RANGER_PASSWORD", ""),
    "sdp_authz.ranger_principal": os.environ.get("GP_DSM_RANGER_PRINCIPAL", ""),
    "sdp_authz.ranger_keytab": os.environ.get("GP_DSM_RANGER_KEYTAB", ""),
    "sdp_authz.refresh_ms": "500",
    "sdp_authz.ranger_max_bytes": "1048576",
}
if "GP_DSM_AUDIT_ENABLED" in os.environ:
    settings["gp_pdp.audit_enabled"] = os.environ["GP_DSM_AUDIT_ENABLED"]
for option in ("brokers", "topic", "security_protocol", "sasl_mechanism", "principal", "keytab",
               "service_name", "user", "password", "ca_file", "timeout_ms"):
    value = os.environ.get("GP_DSM_AUDIT_KAFKA_" + option.upper())
    if value is not None:
        settings["gp_pdp.audit_kafka_" + option] = value
with open(sys.argv[1], "a", encoding="utf-8") as conf:
    for key, value in settings.items():
        if "\n" in value or "\r" in value:
            raise ValueError(f"line break in {key}")
        value = value.replace("\\", "\\\\").replace("'", "''")
        conf.write(f"\n{key} = '{value}'\n")
PY
