#!/bin/sh
# Tests of scripts/release/next-version.sh (record 0018). Each case runs in a
# new temporary git repository. The script exits with 1 if a case fails. The
# variable NEXT_VERSION_SCRIPT gives a different script for the tests, for
# example a changed copy that must make a case fail.
set -eu

script=${NEXT_VERSION_SCRIPT:-$(cd "$(dirname "$0")" && pwd)/next-version.sh}
failures=0
cases=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The git configuration of the user and of the system does not apply. The git
# variables of a hook do not apply: they can point to a different repository.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_COMMON_DIR
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid

# setup <tag>: a new repository with one commit and the tag, or no tag if the
# value is empty.
setup() {
  repo=$(mktemp -d "$tmp/repo.XXXXXX")
  cd "$repo"
  git -c init.defaultBranch=main init -q
  commit "chore: start"
  if [ -n "$1" ]; then
    git tag -a "$1" -m "$1"
  fi
}

# commit <paragraph>...: a commit with one paragraph of the message for each
# argument.
commit() {
  echo "$1" >>work.txt
  git add -A
  for m in "$@"; do
    set -- "$@" -m "$m"
    shift
  done
  git commit -q "$@"
}

# expect <want output> <name>: the script must exit with 0 and write the output.
expect() {
  want=$1
  name=$2
  cases=$((cases + 1))
  if got=$("$script" 2>/dev/null); then
    if [ "$got" = "$want" ]; then
      printf 'ok   %s\n' "$name"
      return
    fi
    printf 'FAIL %s (want "%s", got "%s")\n' "$name" "$want" "$got"
  else
    printf 'FAIL %s (want "%s", got an error)\n' "$name" "$want"
  fi
  failures=$((failures + 1))
}

# expect_error <name>: the script must exit with an error, write nothing to
# stdout and give a message on stderr.
expect_error() {
  name=$1
  cases=$((cases + 1))
  if out=$("$script" 2>"$tmp/stderr"); then
    printf 'FAIL %s (want an error, got "%s")\n' "$name" "$out"
    failures=$((failures + 1))
    return
  fi
  if [ -n "$out" ] || ! grep -q "Release-As\|breaking change" "$tmp/stderr"; then
    printf 'FAIL %s (stdout "%s", stderr "%s")\n' "$name" "$out" "$(cat "$tmp/stderr")"
    failures=$((failures + 1))
    return
  fi
  printf 'ok   %s\n' "$name"
}

# expect_warning <want output> <name>: the script must exit with 0, write the
# output and give a warning on stderr.
expect_warning() {
  want=$1
  name=$2
  cases=$((cases + 1))
  if got=$("$script" 2>"$tmp/stderr") && [ "$got" = "$want" ] && grep -q "warning" "$tmp/stderr"; then
    printf 'ok   %s\n' "$name"
    return
  fi
  printf 'FAIL %s (want "%s" and a warning, got "%s", stderr "%s")\n' "$name" "$want" "${got:-}" "$(cat "$tmp/stderr")"
  failures=$((failures + 1))
}

# The rules of the commit types.
setup ""
expect v0.1.0 "no tag gives v0.1.0"

setup v0.33.11
expect "" "no commit since the tag gives no release"
commit "docs: a page"
commit "ci: a job"
expect "" "docs and ci commits give no release"
commit "fix: a repair"
expect v0.33.12 "a fix gives the next patch version"
commit "feat: a function"
expect v0.34.0 "a feat gives the next minor version"

setup v0.2.0
commit "fix!: a breaking repair"
expect v0.3.0 "a breaking change before 1.0 gives the next minor version"

setup v1.2.3
commit "refactor: a change" "BREAKING CHANGE: the API changes."
expect v2.0.0 "a BREAKING CHANGE footer from 1.0 gives the next major version"

# The footer Release-As.
setup v0.33.11
commit "docs: the summary of Preview 3" "Release-As: 0.34.0"
expect v0.34.0 "Release-As with the next minor version makes a release of a docs commit"

setup v0.33.11
commit "chore: the summary" "release-as:   0.34.0  "
expect v0.34.0 "the name of the footer is not case sensitive, and spaces do not count"

setup v0.33.11
commit "fix: a repair"
commit "docs: the summary" "Release-As: 0.34.0"
expect v0.34.0 "Release-As with the next minor version wins over a fix"

setup v0.33.11
commit "docs: the summary" "Refs #251
Release-As : 0.34.0
Signed-off-by: test <test@example.invalid>"
expect v0.34.0 "a footer in a trailer block with other lines, and a space before the colon, counts"

setup v0.33.11
commit "docs: the mechanism" "Release-As: X.Y.Z must be the next minor version." "The last paragraph."
expect "" "a line of the prose that starts with Release-As is not a footer"

setup v0.33.11
commit "feat: a function" "Release-As: 0.34.0"
commit "docs: the summary" "Release-As: 0.34.0"
expect v0.34.0 "two footers with the next minor version give that version"

setup v1.4.2
commit "docs: the summary" "Release-As: 1.5.0"
expect v1.5.0 "Release-As from 1.0 accepts the next minor version"

setup ""
commit "docs: the first release" "Release-As: 0.1.0"
expect v0.1.0 "Release-As 0.1.0 without a tag gives v0.1.0"

setup v0.33.11
commit "docs: the summary" "Release-As: 0.34.0"
git tag -a v0.34.0 -m v0.34.0
commit "docs: a page"
expect "" "a footer in a commit before the last tag has no effect"
commit "fix: a repair"
expect v0.34.1 "after the tag of the footer, a fix gives the next patch version"

# A footer that is not above the last tag belongs to a release that exists.
for value in 0.33.11 0.33.0 0.32.0 0.1.0; do
  setup v0.33.11
  commit "docs: an earlier summary" "Release-As: $value"
  expect_warning "" "Release-As \"$value\" after v0.33.11 has no effect and gives a warning"
done

setup v0.33.11
commit "docs: an earlier summary" "Release-As: 0.32.0"
commit "fix: a repair"
expect_warning v0.33.12 "a footer below the last tag does not stop the release of a fix"

setup v1.4.2
commit "docs: an earlier summary" "Release-As: 1.4.1"
expect_warning "" "Release-As below the last tag from 1.0 has no effect and gives a warning"

# A footer commit lands after the tag of its own version: a different release
# took the version first.
setup v0.33.11
commit "feat: a function"
git tag -a v0.34.0 -m v0.34.0
commit "docs: the summary of Preview 3" "Release-As: 0.34.0"
expect_warning "" "a footer after the tag of its own version has no effect"
commit "fix: a repair"
expect_warning v0.34.1 "a fix after such a footer gives the next patch version"

for value in 0.33.12 1.0.0 0.35.0 0.034.0 0.032.0 -1.0.0 v0.34.0 0.34 0.34.0.1 latest ""; do
  setup v0.33.11
  commit "docs: the summary" "Release-As: $value"
  expect_error "Release-As \"$value\" after v0.33.11 is refused"
done

setup v0.33.11
commit "docs: the summary" "Release-As: 0.34.0"
commit "docs: a different summary" "Release-As: 0.35.0"
expect_error "a second footer with a different version is refused"

setup v1.4.2
commit "feat!: a breaking function"
commit "docs: the summary" "Release-As: 1.5.0"
expect_error "Release-As with a breaking change from 1.0 is refused"

setup v1.4.2
commit "docs: the summary" "Release-As: 2.0.0"
expect_error "Release-As with the next major version from 1.0 is refused"

echo
echo "$cases cases, $failures failures"
[ "$failures" -eq 0 ]
