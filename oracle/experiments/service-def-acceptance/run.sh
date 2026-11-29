#!/bin/sh
set -eu
definition=${1:?provide a local serviceDef path}
rights=${2:--}
destination=${3:-/results/custom}
if [ "$#" -gt 3 ]; then echo 'expected SERVICEDEF [RIGHTS_MATRIX|-] [OUTPUT_DIR]' >&2; exit 2; fi
# Every attempt has its own generation. Only a completed Java+Go run publishes
# ACCEPTED.json. Failed attempts and all previous results remain inspectable.
exec servicedef-corpus -run "$destination" -service-def "$definition" -rights "$rights"
