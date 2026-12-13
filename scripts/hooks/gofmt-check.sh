#!/bin/sh
# pre-commit: the staged Go files must have the gofmt format.
#
#   scripts/hooks/gofmt-check.sh <staged files>
set -eu
files=""
for path in "$@"; do
  case "$path" in
    *.go) [ -f "$path" ] && files="$files $path" ;;
  esac
done
[ -z "$files" ] && exit 0
# shellcheck disable=SC2086 # The list must split into words.
unformatted=$(gofmt -l $files)
if [ -n "$unformatted" ]; then
  echo "pre-commit: these Go files do not have the gofmt format:" >&2
  printf '%s\n' "$unformatted" | sed 's/^/  /' >&2
  echo "  Run: gofmt -w <file>" >&2
  exit 1
fi
