#!/usr/bin/env bash
set -Eeuo pipefail
. /usr/local/greenplum-db/greenplum_path.sh
export PGPASSWORD="$GREENPLUM_PASSWORD" PGHOST=127.0.0.1 PGUSER=gpadmin PGDATABASE=analytics
exec python3 /opt/gp-pdp/scripts/smoke.py
