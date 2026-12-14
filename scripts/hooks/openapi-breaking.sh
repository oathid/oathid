#!/bin/sh
# CI: no breaking change in the OpenAPI documents since the last release tag.
# oasdiff (Apache-2.0, a Go tool) compares each document with its copy in the
# tag. api/openapi/accepted-changes.md lists the accepted breaking changes.
# The CI cache key of the OpenAPI job hashes this file, thus a new oasdiff
# version gets a new cache.
#
#   scripts/hooks/openapi-breaking.sh
# The full history must be available (git fetch --tags, or fetch-depth: 0).
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
base=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null || true)
if [ -z "$base" ]; then
  echo "No release tag yet. The first release records the first oasdiff baseline."
  exit 0
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for spec in api/openapi/*.yaml; do
  if git cat-file -e "$base:$spec" 2>/dev/null; then
    git show "$base:$spec" > "$tmp/base-$(basename "$spec")"
    go run github.com/oasdiff/oasdiff@v1.43.0 breaking --fail-on ERR \
      --err-ignore api/openapi/accepted-changes.md \
      "$tmp/base-$(basename "$spec")" "$spec"
  fi
done
