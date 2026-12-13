#!/bin/sh
# pre-commit: design documents are never tracked in git (record 0012).
# Stops the commit if a staged path is in .docs/.
#
#   scripts/hooks/no-design-docs.sh <staged files>
set -eu
status=0
for path in "$@"; do
  case "$path" in
    .docs/* | */.docs/*)
      echo "pre-commit: $path is a design document. Design documents are never tracked in git." >&2
      status=1
      ;;
  esac
done
if [ "$status" -ne 0 ]; then
  echo "  Remove it from the index: git restore --staged <path>" >&2
fi
exit "$status"
