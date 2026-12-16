#!/bin/sh
# The summary of a release (issue #251). A release can have the file
# docs/releases/v<version>.md. Its first line is a level-1 heading, for example
# "# v0.34.0: Preview 3": the title of the GitHub release. The text after the
# heading comes before the section of the version in the release notes.
#
#   scripts/release/summary.sh <version> <release notes file>
#
# <version> has no "v", for example 0.34.0. The script runs in the root of the
# repository. Without the file of the version, it does nothing. With the file,
# it puts the text before the content of the release notes file, and writes
# "title=<heading text>" to stdout (for $GITHUB_OUTPUT). A file whose first line
# is not a level-1 heading stops the script with an error. A heading without the
# version (a copy of an earlier summary) also stops it. The release workflow
# calls it after "scripts/release/changelog.sh notes", before the tag.
set -eu

version=${1:?usage: summary.sh <version> <release notes file>}
notes=${2:?usage: summary.sh <version> <release notes file>}
file="docs/releases/v$version.md"
[ -f "$file" ] || exit 0
[ -f "$notes" ] || { echo "summary: the release notes file $notes does not exist" >&2; exit 1; }

first=$(sed -n '1{s/\r$//;p;q;}' "$file")
# The heading text, without the spaces around it and without closing hashes.
case "$first" in
  "# "*) title=$(printf '%s\n' "${first#"# "}" | sed 's/[[:space:]]#*[[:space:]]*$//; s/^[[:space:]]*//; s/[[:space:]]*$//') ;;
  *) title="" ;;
esac
case "$title" in
  "" | "#"*)
    echo "summary: the first line of $file must be a level-1 heading, for example \"# v$version: Preview 3\"" >&2
    exit 1
    ;;
  *"$version"*) ;;
  *)
    echo "summary: the heading \"$title\" of $file does not contain the version $version" >&2
    exit 1
    ;;
esac

# The text after the heading, without the empty lines at its start and its end.
body=$(sed '1d; s/\r$//' "$file" | awk 'NF { started = 1 } started { lines[++n] = $0 } END {
  while (n > 0 && lines[n] ~ /^[[:space:]]*$/) n--
  for (i = 1; i <= n; i++) print lines[i]
}')
if [ -n "$body" ]; then
  tmp=$(mktemp "${notes}.XXXXXX")
  { printf '%s\n\n' "$body"; cat "$notes"; } >"$tmp"
  mv "$tmp" "$notes"
fi
printf 'title=%s\n' "$title"
