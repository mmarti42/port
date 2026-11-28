#!/bin/sh
set -eu
for method in authorizeMulti permissions; do
    caller=alice
    if [ "$method" = permissions ]; then caller=lab_delegate; fi
    wget -qO- --header "X-Remote-User: $caller" --header 'Content-Type: application/json' --post-file "/examples/$method.json" "http://127.0.0.1:8080/authz/v1/$method"
    printf '\n'
done
