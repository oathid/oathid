#!/bin/sh
# pre-push and CI: the license scan of the Go dependencies. go-licenses
# (Apache-2.0) gives the license of each package. scripts/licensescan
# compares the result with .github/license-policy.json.
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
report=$(mktemp)
modules=$(mktemp)
trap 'rm -f "$report" "$modules"' EXIT
go run github.com/google/go-licenses/v2@v2.0.1 report ./... --ignore github.com/oathid/oathid > "$report" 2>/dev/null
go list -m -f '{{.Path}} {{.Version}}' all > "$modules"
go run ./scripts/licensescan -report "$report" -modules "$modules"
