#!/bin/sh
# Tests of scripts/hooks/classify-change.sh. CI runs them in the job "commits".
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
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
expect true docs/how-to/quickstart.md docs/images/logo.svg
expect true docs/reference/intelligence-bundles.md
expect false internal/flow/engine.go
expect false README.md go.mod
expect false api/openapi/accepted-changes.md
expect false docs/how-to/quickstart.md api/openapi/accepted-changes.md
expect false .github/workflows/ci.yml
expect false api/openapi/flow.yaml
# Documentation files that a Go test or a check reads.
expect false docs/errors/flow_expired.md
expect false README.md docs/errors/flow_expired.md
expect false docs/reference/interface-catalog.md
expect false api/vectors/README.md
expect true docs/errors/README.md
# A Markdown file in a folder of Go code: a test or go:embed can read it.
expect false internal/flow/testdata/golden.md
expect false migrations/README.md
expect false ""

got=$("$dir/classify-change.sh" "" HEAD)
[ "$got" = "docs_only=false" ] || { echo "FAIL: empty base gave $got"; fail=1; }
got=$("$dir/classify-change.sh" 0000000000000000000000000000000000000000 HEAD)
[ "$got" = "docs_only=false" ] || { echo "FAIL: zero base gave $got"; fail=1; }

# --since-release: repositories in a temporary folder. The git configuration
# of the user and of the system does not apply. The git variables of a hook
# do not apply: they can point to a different repository.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_COMMON_DIR
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
repo=
g() { git -C "$repo" "$@"; }
new_repo() {
  repo=$tmp/$1
  git -c init.defaultBranch=main init -q "$repo"
}
# change <path>: changes the file, commits it and writes the commit SHA.
change() {
  mkdir -p "$(dirname "$repo/$1")"
  echo "change" >> "$repo/$1"
  g add -- "$1"
  g commit -q -m "change $1"
  g rev-parse HEAD
}
# since <head> <docs_only> <since_tag> <name>
since() {
  got=$(cd "$repo" && "$dir/classify-change.sh" --since-release "$1")
  want=$(printf 'docs_only=%s\nsince_tag=%s' "$2" "$3")
  if [ "$got" != "$want" ]; then
    echo "FAIL: $4: got \"$(printf %s "$got" | tr '\n' ' ')\", want \"$(printf %s "$want" | tr '\n' ' ')\""
    fail=1
  fi
}

new_repo tagged
change main.go > /dev/null
g tag -a v0.1.0 -m v0.1.0
c2=$(change main.go)
c3=$(change README.md)
# The push of c3 has only documentation. But no release has the code of c2.
got=$(cd "$repo" && "$dir/classify-change.sh" "$c2" "$c3")
[ "$got" = "docs_only=true" ] || { echo "FAIL: the push of c3 alone gave $got"; fail=1; }
since "$c3" false v0.1.0 "documentation after code that no release has"

# The release commit has the tag: no change since the tag.
g tag -a v0.2.0 -m v0.2.0 "$c3"
since "$c3" true v0.2.0 "the release commit"
c4=$(change docs/guide.md)
since "$c4" true v0.2.0 "documentation after a release"

# A tag that is not an ancestor of the head does not apply.
g checkout -q -b side
change cmd/side.go > /dev/null
g tag -a v0.3.0 -m v0.3.0
g checkout -q main
since "$c4" true v0.2.0 "a tag that is not an ancestor of the head"

new_repo untagged
change README.md > /dev/null
c2=$(change docs/guide.md)
since "$c2" false "" "no release tag"

# A head that is not a commit stops the script with an error.
if (cd "$repo" && "$dir/classify-change.sh" --since-release 0123456789abcdef0123456789abcdef01234567) > /dev/null 2>&1; then
  echo "FAIL: a head that is not a commit gave no error"
  fail=1
fi

[ "$fail" -eq 0 ] && echo "classify-change: all tests pass"
exit "$fail"
