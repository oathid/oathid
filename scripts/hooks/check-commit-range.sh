#!/bin/sh
# CI: examine each commit of a push or a pull request (record 0012).
#
#   scripts/hooks/check-commit-range.sh <base> <head>
#
# Each commit message must pass scripts/hooks/check-commit-msg.sh. The
# Signed-off-by line must also name the author of the commit (DCO), or be the
# known sign-off of a bot (see signoff_alias). If <base>
# is empty or all zeros (a new branch or a tag), only <head> is examined.
set -eu
base=${1:-}
head=${2:?usage: check-commit-range.sh <base> <head>}
root=$(git rev-parse --show-toplevel)

case "$base" in
  "" | 0000000000000000000000000000000000000000) commits=$head ;;
  *) commits=$(git rev-list --no-merges "$base..$head") ;;
esac

# Some bots sign off with an address that is not their author address. Accept
# only these known pairs (author -> sign-off). Dependabot signs off as
# "dependabot[bot] <support@github.com>".
signoff_alias() {
  case "$1" in
    "dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>")
      echo "dependabot[bot] <support@github.com>" ;;
  esac
}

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
    alias=$(signoff_alias "$author")
    if [ -z "$alias" ] || ! grep -qxF "Signed-off-by: $alias" "$file"; then
      echo "commit $sha: no 'Signed-off-by: $author' line. The sign-off must name the author." >&2
      status=1
    fi
  fi
done
exit "$status"
