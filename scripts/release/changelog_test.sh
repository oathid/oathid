#!/bin/sh
# Tests of scripts/release/changelog.sh (records 0022 and 0026). Each case runs
# in a new temporary git repository. The script exits with 1 if a case fails.
# The variable CHANGELOG_SCRIPT gives a different script to test, for example
# a changed copy that must make a case fail.
set -eu

script=${CHANGELOG_SCRIPT:-$(cd "$(dirname "$0")" && pwd)/changelog.sh}
failures=0
cases=0

setup() {
  repo=$(mktemp -d)
  cd "$repo"
  git init -q -b main
  git config user.name test
  git config user.email test@example.com
  cat >CHANGELOG.md <<'EOF'
# Changelog

## [Unreleased]

## [0.1.0] - 2026-12-13

### Added

- The first release.

[Unreleased]: https://github.com/oathid/example/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/oathid/example/releases/tag/v0.1.0
EOF
  mkdir changelog.d
  echo "# Fragments" >changelog.d/README.md
  git add CHANGELOG.md changelog.d
  git commit -q -m "chore: start"
  git tag v0.1.0
  base=$(git rev-parse HEAD)
}

commit() {
  echo "$1" >>work.txt
  git add -A
  git commit -q -m "$1" ${2:+-m "$2"}
}

# Adds an entry in "## [Unreleased]". The check and the release do not
# accept it: each entry is a fragment.
add_entry() {
  awk '{ print } $0 == "## [Unreleased]" { print ""; print "### Added"; print ""; print "- A new item." }' CHANGELOG.md >CHANGELOG.tmp
  mv CHANGELOG.tmp CHANGELOG.md
}

# fragment <path in changelog.d> <text>: "\n" in the text starts a new line.
fragment() {
  mkdir -p "changelog.d/$(dirname "$1")"
  printf '%b\n' "$2" >"changelog.d/$1"
}

# A feat commit and a second commit that adds one fragment.
feat_with_fragment() {
  commit "feat: add a thing"
  fragment "$1" "${2-- A new item.}"
  git add -A
  git commit -q -m "docs: add the fragment"
}

# Changes the entry of the released version 0.1.0.
change_old_entry() {
  sed -i.bak 's/The first release./The first release, corrected./' CHANGELOG.md && rm -f CHANGELOG.md.bak
}

# A failed release does not stop the tests: the next case fails.
release_commit() {
  "$script" release "$1" 2026-12-14 >/dev/null 2>&1 || true
  git add -A CHANGELOG.md changelog.d
  git commit -q --allow-empty --author "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>" -m "docs(changelog): release $1"
}

# A release commit of an older changelog that has entries in
# "## [Unreleased]". The new version heading goes below "## [Unreleased]",
# thus the entries move to the new version. The release command does not
# accept these entries, thus the test makes the change.
release_entries_commit() {
  sed -i.bak "s/^## \[Unreleased\]\$/## [Unreleased]\\
\\
## [$1] - 2026-12-14/" CHANGELOG.md && rm -f CHANGELOG.md.bak
  git commit -q -a --author "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>" -m "docs(changelog): release $1"
}

expect() {
  want=$1
  name=$2
  shift 2
  cases=$((cases + 1))
  if "$@" >/dev/null 2>&1; then got=pass; else got=fail; fi
  if [ "$got" = "$want" ]; then
    printf 'ok   %s\n' "$name"
  else
    printf 'FAIL %s (want %s, got %s)\n' "$name" "$want" "$got"
    failures=$((failures + 1))
  fi
}

# The commits that need a fragment.

setup
commit "docs: change the guide"
commit "ci: change the workflow"
expect pass "only docs and ci commits need no fragment" "$script" check "$base" HEAD

setup
commit "feat: add a thing"
expect fail "a feat commit without a fragment fails" "$script" check "$base" HEAD

setup
feat_with_fragment added-a-thing.md
expect pass "a feat commit with a fragment passes" "$script" check "$base" HEAD

setup
commit "refactor!: change the API"
expect fail "a breaking change with ! fails without a fragment" "$script" check "$base" HEAD

setup
commit "chore: change a default" "BREAKING CHANGE: the default is different."
expect fail "a BREAKING CHANGE footer fails without a fragment" "$script" check "$base" HEAD

setup
commit "docs(changelog): release 0.2.0"
expect pass "the release commit of the workflow needs no fragment" "$script" check "$base" HEAD

setup
commit "perf: make a thing fast"
expect fail "an unknown base falls back to the last tag" "$script" check 0000000000000000000000000000000000000000 HEAD

setup
commit "fix: correct a thing"
fragment README.md "# Fragments, changed"
git commit -q -am "docs: change the README of the fragments"
expect fail "a change of changelog.d/README.md is not a fragment" "$script" check "$base" HEAD

# The names and the text of the fragments.

for name in added-a-thing.md changed-api-v2.md deprecated-x.md removed-x.md fixed-1.md security-cve-2026-1.md; do
  setup
  feat_with_fragment "$name"
  expect pass "the fragment name $name passes" "$script" check "$base" HEAD
done

# Each range also adds a correct fragment: only the incorrect name can fail.
for name in feature-a-thing.md Added-a-thing.md added_a_thing.md added-A-thing.md added-.md added-a--thing.md added-a-thing.txt added-a-thing.md.bak sub/added-a-thing.md; do
  setup
  fragment added-correct.md "- A correct item."
  feat_with_fragment "$name"
  expect fail "the fragment name $name fails" "$script" check "$base" HEAD
done

setup
feat_with_fragment added-a-thing.md "- One item.\n  The next line of the item.\n- A second item.\n\n"
expect pass "a fragment with two items, a next line and empty lines at the end passes" "$script" check "$base" HEAD

for text in "- A new item.\r" "### Added\n\n- A new item." "A new item." "-A new item." "- One item.\n\n- A second item." "\n- A new item." ""; do
  setup
  fragment added-correct.md "- A correct item."
  feat_with_fragment added-a-thing.md "$text"
  expect fail "the fragment text \"$text\" fails" "$script" check "$base" HEAD
done

setup
commit "docs: change the guide"
fragment removed-x.md "Not a list item."
git add -A
git commit -q -m "docs: add a fragment"
expect fail "an incorrect fragment fails also without a feat commit" "$script" check "$base" HEAD

# "## [Unreleased]" stays empty: each entry is a fragment.

setup
commit "feat: add a thing"
add_entry
git commit -q -am "docs: add the changelog entry"
expect fail "a feat commit with an entry under Unreleased in place of a fragment fails" "$script" check "$base" HEAD

# The range also adds a fragment: only the entry can stop the check.
setup
feat_with_fragment added-a-thing.md
add_entry
git commit -q -am "docs: add the changelog entry"
expect fail "an entry under Unreleased fails, also with a fragment" "$script" check "$base" HEAD

setup
add_entry
git commit -q -am "docs: add the changelog entry"
expect fail "an entry under Unreleased fails, also without a feat commit" "$script" check "$base" HEAD

setup
feat_with_fragment added-a-thing.md
sed -i.bak 's/^## \[Unreleased\]$/## [Unreleased]\
\
### Added/' CHANGELOG.md && rm -f CHANGELOG.md.bak
git commit -q -am "docs: add a subsection heading"
expect fail "a subsection heading alone under Unreleased fails" "$script" check "$base" HEAD

setup
feat_with_fragment added-a-thing.md
sed -i.bak 's/^## \[Unreleased\]$/## [Unreleased]\
\
/' CHANGELOG.md && rm -f CHANGELOG.md.bak
git commit -q -am "docs: add empty lines"
expect pass "empty lines under Unreleased pass" "$script" check "$base" HEAD

setup
sed -i.bak 's/^## \[Unreleased\]$/## [Unreleased]\
\
A line that is not an entry./' CHANGELOG.md && rm -f CHANGELOG.md.bak
git commit -q -am "docs: add a line"
expect fail "a line under Unreleased that is not an entry fails" "$script" check "$base" HEAD

setup
sed -i.bak '/^## \[Unreleased\]$/d' CHANGELOG.md && rm -f CHANGELOG.md.bak
git commit -q -am "docs: remove the heading"
expect fail "a changelog without the heading Unreleased fails" "$script" check "$base" HEAD

# The released sections.

setup
commit "fix(flow): correct a thing"
change_old_entry
git commit -q -am "docs: change an old entry"
expect fail "a change outside Unreleased does not count as an entry" "$script" check "$base" HEAD

setup
feat_with_fragment fixed-a-thing.md
change_old_entry
git commit -q -am "docs: change an old entry"
expect fail "a change of a released section fails, also with a fragment" "$script" check "$base" HEAD

setup
change_old_entry
git commit -q -am "docs: change an old entry"
expect fail "a docs commit that changes a released section fails" "$script" check "$base" HEAD

setup
feat_with_fragment added-a-thing.md
release_commit 0.2.0
commit "docs: change the guide"
expect pass "a release commit in the range can change the released sections" "$script" check "$base" HEAD

setup
feat_with_fragment added-a-thing.md
before_release=$(git rev-parse HEAD)
release_commit 0.2.0
expect pass "a range with only the release commit passes" "$script" check "$before_release" HEAD

setup
commit "feat: add a thing"
change_old_entry
git commit -q -am "docs: change an old entry"
git commit -q --allow-empty -m "docs(changelog): release 0.2.0"
expect fail "a release subject from a person does not start the range" "$script" check "$base" HEAD

setup
feat_with_fragment added-a-thing.md
release_commit 0.2.0
sed -i.bak 's/^- A new item.$/- A new item.\
- An entry in the wrong section./' CHANGELOG.md && rm -f CHANGELOG.md.bak
git commit -q --allow-empty -am "docs: add an entry"
expect fail "an entry in a released section after the release commit fails" "$script" check "$base" HEAD

setup
git checkout -q -b topic
feat_with_fragment added-a-thing.md
git checkout -q main
feat_with_fragment fixed-other-thing.md
release_commit 0.2.0
main_head=$(git rev-parse HEAD)
git checkout -q topic
expect pass "a commit on main that the head does not have is not a change of the range" "$script" check "$main_head" HEAD

# A branch from before a release of an older changelog. The branch "main"
# has an entry in "## [Unreleased]". The branch "topic" adds a line below that
# entry. The release commit on "main" moves the entry. Then git merges "topic"
# without a conflict, but its line goes in the released section (sdk-node #41,
# oathid #116). The branch "topic" also adds a fragment: only the check of the
# released sections can find the line.

setup
add_entry
git commit -q -am "feat: add a first thing"
git checkout -q -b topic
feat_with_fragment added-second-thing.md
sed -i.bak 's/^- A new item.$/- A new item.\
- A second item./' CHANGELOG.md && rm -f CHANGELOG.md.bak
git commit -q -am "docs: add the changelog entry"
git checkout -q main
release_entries_commit 0.2.0
released=$(git rev-parse HEAD)
expect fail "a branch from before a release with a line in Unreleased fails before the merge" "$script" check "$released" topic
git merge -q --no-ff --no-edit topic
expect pass "git merged the branch and put its line in the released section" sh -c 'sed -n "/^## \[0.2.0\]/,/^## \[0.1.0\]/p" CHANGELOG.md | grep -Fxq -e "- A second item."'
expect fail "the merge of that branch fails on main" "$script" check "$released" HEAD

# The same merge, but the branch has only a docs commit and no fragment.
setup
add_entry
git commit -q -am "feat: add a first thing"
git checkout -q -b topic
sed -i.bak 's/^- A new item.$/- A new item.\
- A second item./' CHANGELOG.md && rm -f CHANGELOG.md.bak
git commit -q -am "docs: add an entry"
git checkout -q main
release_entries_commit 0.2.0
released=$(git rev-parse HEAD)
expect fail "a docs branch from before a release fails before the merge" "$script" check "$released" topic
git merge -q --no-ff --no-edit topic
expect fail "the merge of that docs branch fails on main" "$script" check "$released" HEAD

setup
feat_with_fragment added-first-thing.md
git checkout -q -b topic
feat_with_fragment added-second-thing.md
git checkout -q main
release_commit 0.2.0
released=$(git rev-parse HEAD)
expect pass "a branch from before a release with a fragment passes before the merge" "$script" check "$released" topic
git merge -q --no-ff --no-edit topic
expect pass "the merge of that branch passes on main and keeps its fragment" sh -c '"$0" check "$1" HEAD && [ -f changelog.d/added-second-thing.md ]' "$script" "$released"

setup
git checkout -q -b topic
feat_with_fragment added-a-thing.md
git checkout -q main
commit "docs: change the guide"
expect pass "a branch with a merge conflict is examined alone" "$script" check main topic

setup
git checkout -q -b topic
commit "feat: add a thing"
git checkout -q main
commit "docs: change the guide"
expect fail "a branch with a merge conflict and no fragment fails" "$script" check main topic

# The release.

setup
fragment added-a-thing.md "- A new item."
expect pass "release moves the fragments" "$script" release 0.2.0 2026-12-14
expect pass "the new version has its heading" grep -Fxq "## [0.2.0] - 2026-12-14" CHANGELOG.md
expect pass "Unreleased stays and is empty" sh -c '[ "$(sed -n "/^## \[Unreleased\]/,/^## \[0.2.0\]/p" CHANGELOG.md | grep -c "^- ")" -eq 0 ]'
expect pass "the Unreleased link compares from the new version" grep -Fxq "[Unreleased]: https://github.com/oathid/example/compare/v0.2.0...HEAD" CHANGELOG.md
expect pass "the new version link compares from the previous version" grep -Fxq "[0.2.0]: https://github.com/oathid/example/compare/v0.1.0...v0.2.0" CHANGELOG.md
expect pass "notes give the entries of the version" sh -c '[ "$("$0" notes 0.2.0)" = "$(printf "### Added\n\n- A new item.")" ]' "$script"
expect fail "a second release of the same version fails" "$script" release 0.2.0 2026-12-14

setup
fragment security-a.md "- A security item."
fragment fixed-b.md "- A fixed item."
fragment added-c.md "- A fragment item.\n  The next line."
fragment added-b.md "- A first fragment item."
fragment deprecated-d.md "- A deprecated item."
expect pass "release moves the fragments of all sections" "$script" release 0.2.0 2026-12-14
expect pass "the version groups the fragments in the order of Keep a Changelog and of their names" sh -c '[ "$("$0" notes 0.2.0)" = "$(printf "### Added\n\n- A first fragment item.\n- A fragment item.\n  The next line.\n\n### Deprecated\n\n- A deprecated item.\n\n### Fixed\n\n- A fixed item.\n\n### Security\n\n- A security item.")" ]' "$script"
expect pass "release deletes the fragments and keeps changelog.d/README.md" sh -c '[ "$(ls -A changelog.d)" = README.md ]'
expect pass "the file after the release has an empty Unreleased and the old version" sh -c '[ "$(sed -n "/^## \[Unreleased\]/,/^## \[0.2.0\]/p" CHANGELOG.md | grep -c "^[-#]")" -eq 2 ] && grep -Fxq -e "- The first release." CHANGELOG.md'

setup
feat_with_fragment changed-b.md
fragment added-a.md "- A fragment item."
expect pass "release with fragments only passes" "$script" release 0.2.0 2026-12-14
expect pass "notes give the fragments of the version" sh -c '[ "$("$0" notes 0.2.0)" = "$(printf "### Added\n\n- A fragment item.\n\n### Changed\n\n- A new item.")" ]' "$script"

# Each case also has a correct fragment: only the other file can stop the
# release.
setup
fragment added-a-thing.md "- A new item."
fragment notes.txt "- Not a fragment name."
cp CHANGELOG.md CHANGELOG.before
expect fail "release fails with a file in changelog.d that is not a fragment" "$script" release 0.2.0 2026-12-14
expect pass "a failed release keeps the changelog and the fragments" sh -c 'cmp -s CHANGELOG.md CHANGELOG.before && [ -f changelog.d/notes.txt ] && [ -f changelog.d/added-a-thing.md ]'

setup
fragment added-a-thing.md "- A fragment item."
add_entry
cp CHANGELOG.md CHANGELOG.before
expect fail "release fails with an entry under Unreleased" "$script" release 0.2.0 2026-12-14
expect pass "a release that fails for an entry keeps the changelog and the fragments" sh -c 'cmp -s CHANGELOG.md CHANGELOG.before && [ -f changelog.d/added-a-thing.md ]'

setup
fragment added-a-thing.md "- A fragment item."
sed -i.bak 's/^## \[Unreleased\]$/## [Unreleased]\
\
### Added/' CHANGELOG.md && rm -f CHANGELOG.md.bak
expect fail "release fails with a subsection heading alone under Unreleased" "$script" release 0.2.0 2026-12-14

setup
expect fail "release fails if there is no fragment" "$script" release 0.2.0 2026-12-14
expect fail "release fails with an incorrect date" "$script" release 0.2.0 14-12-2026
expect fail "notes fail for a version that is not in the file" "$script" notes 9.9.9

echo
echo "$cases cases, $failures failures"
[ "$failures" -eq 0 ]
