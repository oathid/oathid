#!/bin/sh
# pre-commit and pre-push: lint the OpenAPI documents with vacuum (MIT, a Go
# tool). The CI workflow uses the same version.
#
#   scripts/hooks/openapi-lint.sh [<staged files>]
# With file arguments, the lint runs only if a staged file is in api/openapi/.
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
if [ "$#" -gt 0 ]; then
  changed=no
  for path in "$@"; do
    case "$path" in api/openapi/*) changed=yes ;; esac
  done
  [ "$changed" = yes ] || exit 0
fi
status=0
for spec in api/openapi/*.yaml; do
  [ -f "$spec" ] || continue
  go run github.com/daveshanley/vacuum@v0.43.0 lint --no-style --errors "$spec" || status=1
done
exit "$status"
