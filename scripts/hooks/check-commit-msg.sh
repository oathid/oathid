#!/bin/sh
# commit-msg hook and CI check (record 0012).
#
#   scripts/hooks/check-commit-msg.sh <file with the commit message>
#
# Rules:
#   1. The first line obeys Conventional Commits 1.0.0:
#      <type>[(<scope>)][!]: <description>
#      Types: feat fix docs style refactor perf test build ci chore revert
#   2. The message has a "Signed-off-by: Name <email>" trailer (DCO).
#   3. A message that starts with "Merge " passes (merge commits).
set -eu

file=${1:?usage: check-commit-msg.sh <message-file>}

# Git removes the comment lines after the hook. Ignore them here.
message=$(grep -v '^#' "$file" || true)
subject=$(printf '%s\n' "$message" | sed -n '/[^[:space:]]/{p;q;}')

case "$subject" in
  "Merge "*) exit 0 ;;
esac

types='feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert'
status=0

if ! printf '%s\n' "$subject" | grep -Eq "^($types)(\([^()[:space:]][^()]*\))?!?: [^[:space:]].*$"; then
  echo "commit-msg: the first line does not obey Conventional Commits 1.0.0:" >&2
  echo "  $subject" >&2
  echo "  Use: <type>[(<scope>)][!]: <description>" >&2
  echo "  Types: feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert" >&2
  status=1
fi

if ! printf '%s\n' "$message" | grep -Eq '^Signed-off-by: [^<]+ <[^<>@[:space:]]+@[^<>[:space:]]+>[[:space:]]*$'; then
  echo "commit-msg: the message has no 'Signed-off-by: Name <email>' line (DCO)." >&2
  echo "  Use 'git commit -s'." >&2
  status=1
fi

exit "$status"
