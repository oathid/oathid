#!/bin/sh
# CI: examine each commit of a push or a pull request (record 0012).
#
#   scripts/hooks/check-commit-range.sh <base> <head>
#
# Each commit message must pass scripts/hooks/check-commit-msg.sh. The
# Signed-off-by line must also name the author of the commit (DCO). If <base>
# is empty or all zeros (a new branch or a tag), only <head> is examined.
set -eu
base=${1:-}
head=${2:?usage: check-commit-range.sh <base> <head>}
root=$(git rev-parse --show-toplevel)

case "$base" in
  "" | 0000000000000000000000000000000000000000) commits=$head ;;
  *) commits=$(git rev-list --no-merges "$base..$head") ;;
esac

status=0
file=$(mktemp)
trap 'rm -f "$file"' EXIT
for sha in $commits; do
  git log -1 --format=%B "$sha" > "$file"
  if ! "$root/scripts/hooks/check-commit-msg.sh" "$file"; then
    echo "  in commit $sha" >&2
    status=1
    continue
  fi
  case "$(head -n 1 "$file")" in "Merge "*) continue ;; esac
  author=$(git log -1 --format='%an <%ae>' "$sha")
  if ! grep -qxF "Signed-off-by: $author" "$file"; then
    echo "commit $sha: no 'Signed-off-by: $author' line. The sign-off must name the author." >&2
    status=1
  fi
done
exit "$status"
