#!/bin/sh
# CI: classify a range of commits. It prints "docs_only=true" if each changed
# file is documentation, else "docs_only=false". CI skips the Go build, the
# tests and the image build for a change that is only documentation.
#
#   scripts/hooks/classify-change.sh <base sha> <head sha>
#   scripts/hooks/classify-change.sh --files < list of paths
#
# Documentation is each file "*.md" and each file below "docs/". The file
# api/openapi/accepted-changes.md is not documentation: the oasdiff check
# reads it. Without a base (a first push or a manual run), the result is
# "docs_only=false".
set -eu

classify() {
  any=no
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    any=yes
    case "$path" in
      api/openapi/accepted-changes.md) echo "docs_only=false"; return 0 ;;
      docs/* | *.md) ;;
      *) echo "docs_only=false"; return 0 ;;
    esac
  done
  if [ "$any" = yes ]; then echo "docs_only=true"; else echo "docs_only=false"; fi
}

if [ "${1:-}" = "--files" ]; then
  classify
  exit 0
fi

base=${1:-}
head=${2:-HEAD}
case "$base" in
  "" | 0000000000000000000000000000000000000000)
    echo "docs_only=false"
    exit 0
    ;;
esac
if ! git cat-file -e "${base}^{commit}" 2>/dev/null; then
  echo "docs_only=false"
  exit 0
fi
# Three dots: the changes of the head since the merge base. No rename
# detection: a renamed file shows its old path too.
git diff --no-renames --name-only "$base...$head" | classify
