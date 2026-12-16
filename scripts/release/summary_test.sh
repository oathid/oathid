#!/bin/sh
# Tests of scripts/release/summary.sh (issue #251). Each case runs in a new
# temporary folder. The script exits with 1 if a case fails. The variable
# SUMMARY_SCRIPT gives a different script for the tests, for example a changed
# copy that must make a case fail.
set -eu

script=${SUMMARY_SCRIPT:-$(cd "$(dirname "$0")" && pwd)/summary.sh}
failures=0
cases=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

notes_text='## [0.34.0] - 2026-12-20

### Added

- A new item.'

# setup: a new folder with docs/releases/ and the release notes of the
# changelog in notes.md.
setup() {
  dir=$(mktemp -d "$tmp/case.XXXXXX")
  cd "$dir"
  mkdir -p docs/releases
  printf '%s\n' "$notes_text" >notes.md
}

# check <name> <status> <stdout> <notes>: the script with the version 0.34.0
# must exit with the status (0 or 1), write the stdout, and leave the notes.
check() {
  name=$1
  cases=$((cases + 1))
  status=0
  out=$("$script" 0.34.0 notes.md 2>"$tmp/stderr") || status=$?
  [ "$status" -eq 0 ] || status=1
  got_notes=$(cat notes.md)
  if [ "$status" = "$2" ] && [ "$out" = "$3" ] && [ "$got_notes" = "$4" ]; then
    printf 'ok   %s\n' "$name"
    return
  fi
  printf 'FAIL %s\n  status %s (want %s)\n  stdout "%s" (want "%s")\n  notes:\n%s\n  want:\n%s\n  stderr: %s\n' \
    "$name" "$status" "$2" "$out" "$3" "$got_notes" "$4" "$(cat "$tmp/stderr")"
  failures=$((failures + 1))
}

setup
check "without the file of the version, nothing changes" 0 "" "$notes_text"

setup
printf '# v0.33.0: Preview 2\n\nThe summary of Preview 2.\n' >docs/releases/v0.33.0.md
check "the file of a different version does not apply" 0 "" "$notes_text"

setup
cat >docs/releases/v0.34.0.md <<'EOF'
# v0.34.0: Preview 3

This release is the summary of Preview 3.

- Sign-in methods and extensions.
EOF
check "the heading gives the title, and the text comes before the notes" 0 "title=v0.34.0: Preview 3" "This release is the summary of Preview 3.

- Sign-in methods and extensions.

$notes_text"

setup
printf '# v0.34.0: Preview 3\n\n\n\nThe summary.\n\n\n' >docs/releases/v0.34.0.md
check "empty lines at the start and the end of the text do not count" 0 "title=v0.34.0: Preview 3" "The summary.

$notes_text"

setup
printf '# v0.34.0: Preview 3\n   \n\nThe summary.\n  \n\t\n' >docs/releases/v0.34.0.md
check "lines with only spaces at the start and the end of the text do not count" 0 "title=v0.34.0: Preview 3" "The summary.

$notes_text"

setup
printf '# v0.34.0: Preview 3\r\n\r\nThe summary.\r\n' >docs/releases/v0.34.0.md
check "a file with CRLF line ends gives the same result" 0 "title=v0.34.0: Preview 3" "The summary.

$notes_text"

setup
printf '#   v0.34.0: Preview 3   \n' >docs/releases/v0.34.0.md
check "a file with only the heading gives the title and keeps the notes" 0 "title=v0.34.0: Preview 3" "$notes_text"

setup
printf '# v0.34.0: Preview 3 ##\n\nThe summary.\n' >docs/releases/v0.34.0.md
check "closing hashes of the heading are not part of the title" 0 "title=v0.34.0: Preview 3" "The summary.

$notes_text"

for first in "v0.34.0: Preview 3" "## v0.34.0: Preview 3" "#v0.34.0: Preview 3" "#   " "" "# v0.33.0: Preview 2" "# Preview 3"; do
  setup
  printf '%s\n\nThe summary.\n' "$first" >docs/releases/v0.34.0.md
  check "the first line \"$first\" is refused, and the notes stay" 1 "" "$notes_text"
done

setup
printf '# v0.34.0: Preview 3\n' >docs/releases/v0.34.0.md
rm notes.md
cases=$((cases + 1))
if "$script" 0.34.0 notes.md >/dev/null 2>&1; then
  printf 'FAIL a missing release notes file gives no error\n'
  failures=$((failures + 1))
else
  printf 'ok   a missing release notes file gives an error\n'
fi

echo
echo "$cases cases, $failures failures"
[ "$failures" -eq 0 ]
