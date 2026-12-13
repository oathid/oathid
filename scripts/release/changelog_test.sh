#!/bin/sh
# Tests of scripts/release/changelog.sh (record 0022). Each case runs in a new
# temporary git repository. The script exits with 1 if a case fails.
set -eu

script=$(cd "$(dirname "$0")" && pwd)/changelog.sh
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
  git add CHANGELOG.md
  git commit -q -m "chore: start"
  git tag v0.1.0
  base=$(git rev-parse HEAD)
}

commit() {
  echo "$1" >>work.txt
  git add -A
  git commit -q -m "$1" ${2:+-m "$2"}
}

add_entry() {
  awk '{ print } $0 == "## [Unreleased]" { print ""; print "### Added"; print ""; print "- A new item." }' CHANGELOG.md >CHANGELOG.tmp
  mv CHANGELOG.tmp CHANGELOG.md
}

expect() {
  want=$1
  name=$2
  shift 2
  cases=$((cases + 1))
  if "$@" >/dev/null 2>&1; then got=pass; else got=fail; fi
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name (want $want, got $got)"
    failures=$((failures + 1))
  fi
}

setup
commit "docs: change the guide"
commit "ci: change the workflow"
expect pass "only docs and ci commits need no entry" "$script" check "$base" HEAD

setup
commit "feat: add a thing"
expect fail "a feat commit without an entry fails" "$script" check "$base" HEAD

setup
commit "fix(flow): correct a thing"
sed -i.bak 's/The first release./The first release, corrected./' CHANGELOG.md && rm -f CHANGELOG.md.bak
git commit -q -am "docs: change an old entry"
expect fail "a change outside Unreleased does not count" "$script" check "$base" HEAD

setup
commit "feat: add a thing"
add_entry
git commit -q -am "docs: add the changelog entry"
expect pass "a feat commit with an entry passes" "$script" check "$base" HEAD

setup
commit "refactor!: change the API"
expect fail "a breaking change with ! fails without an entry" "$script" check "$base" HEAD

setup
commit "chore: change a default" "BREAKING CHANGE: the default is different."
expect fail "a BREAKING CHANGE footer fails without an entry" "$script" check "$base" HEAD

setup
commit "docs(changelog): release 0.2.0"
expect pass "the release commit of the workflow needs no entry" "$script" check "$base" HEAD

setup
commit "perf: make a thing fast"
expect fail "an unknown base falls back to the last tag" "$script" check 0000000000000000000000000000000000000000 HEAD

setup
add_entry
expect pass "release moves the unreleased entries" "$script" release 0.2.0 2026-12-14
expect pass "the new version has its heading" grep -Fxq "## [0.2.0] - 2026-12-14" CHANGELOG.md
expect pass "Unreleased stays and is empty" sh -c '[ "$(sed -n "/^## \[Unreleased\]/,/^## \[0.2.0\]/p" CHANGELOG.md | grep -c "^- ")" -eq 0 ]'
expect pass "the Unreleased link compares from the new version" grep -Fxq "[Unreleased]: https://github.com/oathid/example/compare/v0.2.0...HEAD" CHANGELOG.md
expect pass "the new version link compares from the previous version" grep -Fxq "[0.2.0]: https://github.com/oathid/example/compare/v0.1.0...v0.2.0" CHANGELOG.md
expect pass "notes give the entries of the version" sh -c '[ "$("$0" notes 0.2.0)" = "$(printf "### Added\n\n- A new item.")" ]' "$script"
expect fail "a second release of the same version fails" "$script" release 0.2.0 2026-12-14

setup
expect fail "release fails if Unreleased has no entry" "$script" release 0.2.0 2026-12-14
expect fail "release fails with an incorrect date" "$script" release 0.2.0 14-12-2026
expect fail "notes fail for a version that is not in the file" "$script" notes 9.9.9

echo
echo "$cases cases, $failures failures"
[ "$failures" -eq 0 ]
