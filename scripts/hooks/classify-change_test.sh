#!/bin/sh
# Tests of scripts/hooks/classify-change.sh. CI runs them in the job "commits".
set -eu
dir=$(dirname "$0")
fail=0

expect() {
  want=$1
  shift
  got=$(printf '%s\n' "$@" | "$dir/classify-change.sh" --files)
  if [ "$got" != "docs_only=$want" ]; then
    echo "FAIL: $* gave $got, want docs_only=$want"
    fail=1
  fi
}

expect true README.md
expect true CHANGELOG.md docs/how-to/quickstart.md
expect true docs/errors/flow_expired.md docs/images/logo.svg
expect false internal/flow/engine.go
expect false README.md go.mod
expect false api/openapi/accepted-changes.md
expect false docs/how-to/quickstart.md api/openapi/accepted-changes.md
expect false .github/workflows/ci.yml
expect false api/openapi/flow.yaml
expect false ""

got=$("$dir/classify-change.sh" "" HEAD)
[ "$got" = "docs_only=false" ] || { echo "FAIL: empty base gave $got"; fail=1; }
got=$("$dir/classify-change.sh" 0000000000000000000000000000000000000000 HEAD)
[ "$got" = "docs_only=false" ] || { echo "FAIL: zero base gave $got"; fail=1; }

[ "$fail" -eq 0 ] && echo "classify-change: all tests pass"
exit "$fail"
