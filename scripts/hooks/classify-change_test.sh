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

# --push: repositories in a temporary folder. The git configuration of the
# user and of the system does not apply. The git variables of a hook do not
# apply: they can point to a different repository.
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
# change <path> <paragraph>...: changes the file and commits it. Each
# paragraph is one paragraph of the commit message. It writes the commit SHA.
change() {
  file=$1
  shift
  mkdir -p "$(dirname "$repo/$file")"
  echo "change" >> "$repo/$file"
  g add -- "$file"
  for m in "$@"; do
    set -- "$@" -m "$m"
    shift
  done
  g commit -q "$@"
  g rev-parse HEAD
}
# merge <branch> <message>: merges the branch into main with a merge commit
# and writes the commit SHA.
merge() {
  g checkout -q main
  g merge -q --no-ff -m "$2" "$1"
  g rev-parse HEAD
}
# push <before> <head> <docs_only> <reason> <name>
push() {
  got=$(cd "$repo" && "$dir/classify-change.sh" --push "$1" "$2")
  want=$(printf 'docs_only=%s\nreason=%s' "$3" "$4")
  if [ "$got" != "$want" ]; then
    echo "FAIL: $5: got \"$(printf %s "$got" | tr '\n' ' ')\", want \"$(printf %s "$want" | tr '\n' ' ')\""
    fail=1
  fi
}

new_repo tagged
c0=$(change main.go "feat: first")
g tag -a v0.1.0 -m v0.1.0
# Rule 1: code in the push. No commit since the tag makes a release.
c1=$(change internal/a.go "refactor: move a")
push "$c0" "$c1" false code "code in the push"
# Rule 2: a push of documentation after a commit that makes no release.
c2=$(change README.md "docs: a")
push "$c1" "$c2" true "no release" "documentation after a refactor"
# The rule of a pull request with real commits: the changes since the merge
# base.
got=$(cd "$repo" && "$dir/classify-change.sh" "$c1" "$c2")
[ "$got" = "docs_only=true" ] || { echo "FAIL: pull request with documentation gave $got"; fail=1; }
got=$(cd "$repo" && "$dir/classify-change.sh" "$c0" "$c2")
[ "$got" = "docs_only=false" ] || { echo "FAIL: pull request with code gave $got"; fail=1; }
# Rule 2: a push of documentation after a feat that has no release.
c3=$(change internal/b.go "feat: add b")
c4=$(change docs/b.md "docs: b")
push "$c3" "$c4" false "release v0.2.0" "documentation after a feat"
# The release commit has the tag: no commit since the tag makes a release.
c5=$(change CHANGELOG.md "docs(changelog): release 0.2.0")
g tag -a v0.2.0 -m v0.2.0
push "$c4" "$c5" true "no release" "the release commit"
# Breaking changes: "!" and the footer.
c6=$(change internal/b.go "fix!: remove b")
c7=$(change docs/b.md "docs: b is removed")
push "$c6" "$c7" false "release v0.3.0" "documentation after fix!"
g tag -a v0.3.0 -m v0.3.0
c8=$(change internal/a.go "refactor: rename a" "BREAKING CHANGE: a has a new name.")
c9=$(change docs/a.md "docs: a has a new name")
push "$c8" "$c9" false "release v0.4.0" "documentation after a BREAKING CHANGE footer"
g tag -a v0.4.0 -m v0.4.0
# Merge commits: the commits of a merged branch count, a merge commit does not.
g checkout -q -b feat-c
change internal/c.go "feat: add c" > /dev/null
m1=$(merge feat-c "Merge pull request #1 from test/feat-c")
g checkout -q -b docs-c
change docs/c.md "docs: c" > /dev/null
m2=$(merge docs-c "Merge pull request #2 from test/docs-c")
push "$m1" "$m2" false "release v0.5.0" "documentation after a merged feat"
g tag -a v0.5.0 -m v0.5.0
g checkout -q -b docs-d
change docs/d.md "docs: d" > /dev/null
m3=$(merge docs-d "feat: a merge commit with the subject of a feat")
push "$m2" "$m3" true "no release" "a merge commit with the subject of a feat"
# No base: the before value is empty, zero or not a commit.
push "" "$m3" false "no base" "an empty before value"
push 0000000000000000000000000000000000000000 "$m3" false "no base" "a zero before value"
push 0123456789abcdef0123456789abcdef01234567 "$m3" false "no base" "a before value that is not a commit"
# A side branch with a tag: its commit is not an ancestor of main.
g checkout -q -b side
s1=$(change docs/side.md "feat: side")
g tag -a v0.9.0 -m v0.9.0
g checkout -q main
push "$s1" "$m3" false "no base" "a before value that is not an ancestor of the head"
# The tag of the side branch does not apply: the release is v0.6.0, not v0.10.0.
e1=$(change internal/e.go "feat: add e")
e2=$(change docs/e.md "docs: e")
push "$e1" "$e2" false "release v0.6.0" "a tag that is not an ancestor of the head"

# A Release-As footer with the next minor version makes a release of a docs
# commit: the push of documentation runs all jobs.
new_repo release-as
r0=$(change main.go "feat: first")
g tag -a v0.1.0 -m v0.1.0
r1=$(change docs/a.md "docs: a")
r2=$(change docs/releases/v0.2.0.md "docs: the summary of v0.2.0" "Release-As: 0.2.0")
push "$r1" "$r2" false "release v0.2.0" "documentation with a Release-As footer"
# A footer with a different version stops the script with an error.
r3=$(change docs/b.md "docs: b" "Release-As: 0.3.0")
if (cd "$repo" && "$dir/classify-change.sh" --push "$r2" "$r3") > /dev/null 2>&1; then
  echo "FAIL: a Release-As footer that is not the next minor version gave no error"
  fail=1
fi

# Without a release tag, the first version is due.
new_repo untagged
d0=$(change README.md "docs: readme")
d1=$(change docs/guide.md "docs: guide")
push "$d0" "$d1" false "release v0.1.0" "no release tag"

# A head that is not a commit stops the script with an error.
if (cd "$repo" && "$dir/classify-change.sh" --push "$d0" 0123456789abcdef0123456789abcdef01234567) > /dev/null 2>&1; then
  echo "FAIL: a head that is not a commit gave no error"
  fail=1
fi

[ "$fail" -eq 0 ] && echo "classify-change: all tests pass"
exit "$fail"
