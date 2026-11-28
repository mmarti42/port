#!/bin/sh
set -eu

# The source module is obtained separately, for example through the Go module
# cache. This check itself only reads local files and needs no network.
case "$#" in
    1) upstream=$(cd "$1" && pwd) ;;
    *) echo "usage: sh scripts/verify-goja.sh /path/to/pinned/goja/module" >&2; exit 2 ;;
esac
root=$(cd "$(dirname "$0")/.." && pwd)
vendor="$root/internal/thirdparty/goja"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
(cd "$upstream" && sha256sum -c "$vendor/upstream.sha256") > /dev/null
(cd "$vendor" && find . -type f \( -name '*.go' -o -name 'go.mod' -o -name 'go.sum' -o -iname '*license*' \) | LC_ALL=C sort) > "$scratch/files"
sed 's/^[^ ]*  //' "$vendor/upstream.sha256" > "$scratch/pinned"
cmp "$scratch/files" "$scratch/pinned"
: > "$scratch/changes"
while read -r digest relative; do
    name=${relative#./}
    diff -u -L "a/$name" -L "b/$name" "$upstream/$relative" "$vendor/$relative" >> "$scratch/changes" || test "$?" = 1
done < "$vendor/upstream.sha256"
cmp "$scratch/changes" "$vendor/direct-eval.patch"
echo "Verified pinned Goja sources and direct eval patch"
