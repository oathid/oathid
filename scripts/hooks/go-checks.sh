#!/bin/sh
# pre-push: the Go checks. go vet, the short tests, and the license scan of
# the Go dependencies against .github/license-policy.json.
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
[ -f go.mod ] || exit 0
go vet ./...
go test -short ./...
scripts/hooks/license-scan.sh
