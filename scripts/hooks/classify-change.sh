#!/bin/sh
# CI: classify a change. It prints "docs_only=true" if each changed file is
# documentation, else "docs_only=false". CI skips the Go build, the tests,
# the image build and the conformance suite for a change that is only
# documentation.
#
#   scripts/hooks/classify-change.sh <base sha> <head sha>
#   scripts/hooks/classify-change.sh --push <before sha> <head sha>
#   scripts/hooks/classify-change.sh --files < list of paths
#
# <base sha> <head sha> (a pull request): the changes of the head since the
# merge base. Without a base (for example, a manual run), the result is
# "docs_only=false".
#
# --push <before sha> <head sha> (a push to main). Two rules give the result.
#   1. The files of the push are the changes of the head since <before sha>.
#      One file that is not documentation gives "docs_only=false".
#   2. A push without such a file gives "docs_only=false" only if a commit
#      since the last release tag (an ancestor of the head) makes a release.
#      scripts/release/next-version.sh gives this result. Thus the rule is
#      the rule of the release: feat, fix, perf, a breaking change ("!" or
#      a "BREAKING CHANGE" footer) or a "Release-As" footer with the next
#      minor version. A "Release-As" footer with a different version stops
#      the script with an error. Merge commits do not count. Else the
#      result is "docs_only=true": a ci, test, refactor or chore commit had
#      all jobs in the CI of its pull request.
# Thus the run that can release code runs all jobs. The release commit has
# its tag: no commit since the tag makes a release, thus "docs_only=true".
# Without a release tag, next-version.sh gives the first version, thus
# "docs_only=false". Without <before sha> (a first push), or if it is not a
# commit or not an ancestor of the head, the result is "docs_only=false". A
# second line "reason=..." gives the rule that gave the result. If the head
# is not a commit, the script stops with an error.
#
# Documentation is each file "*.md" and each file below "docs/". The Go job,
# the image build and the conformance suite do not run for documentation.
# Thus a file that these jobs can read is not documentation:
#   - Each file below "api/": the Go tests of the OpenAPI documents and
#     "go run ./scripts/vectors -check" read this folder.
#   - Each file below "docs/errors/", but not its README.md:
#     internal/httpx/problem_test.go reads them.
#   - docs/reference/interface-catalog.md: module/catalog_doc_test.go reads
#     it.
#   - Each file below a folder of Go code (cmd, ext, internal, migrations,
#     module, oathidcmd, scripts): a test can read it, or go:embed can put it
#     in the binary.
# When one of these jobs starts to read a different file of this type, add
# it to this list and to the patterns below. For the checks that always run
# (for example, the changelog check), a pattern is not necessary.
set -eu

classify() {
  any=no
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    any=yes
    case "$path" in
      docs/errors/README.md) ;;
      api/* | docs/errors/* | docs/reference/interface-catalog.md | \
        cmd/* | ext/* | internal/* | migrations/* | module/* | oathidcmd/* | scripts/*)
        echo "docs_only=false"
        return 0
        ;;
      docs/* | *.md) ;;
      *) echo "docs_only=false"; return 0 ;;
    esac
  done
  if [ "$any" = yes ]; then echo "docs_only=true"; else echo "docs_only=false"; fi
}

if [ "${1:-}" = "--files" ]; then
  classify
  exit 0
fi

if [ "${1:-}" = "--push" ]; then
  before=${2:-}
  head=${3:-HEAD}
  if ! git cat-file -e "${head}^{commit}" 2>/dev/null; then
    echo "classify-change: $head is not a commit" >&2
    exit 1
  fi
  case "$before" in
    "" | 0000000000000000000000000000000000000000)
      printf 'docs_only=false\nreason=no base\n'
      exit 0
      ;;
  esac
  # A force push can give a <before sha> that is not an ancestor of the head.
  if ! git cat-file -e "${before}^{commit}" 2>/dev/null ||
    ! git merge-base --is-ancestor "$before" "$head"; then
    printf 'docs_only=false\nreason=no base\n'
    exit 0
  fi
  # Rule 1. An error of git diff stops the script (set -e). No rename
  # detection: a renamed file shows its previous path too.
  files=$(git diff --no-renames --name-only "$before" "$head")
  if [ -n "$files" ] && [ "$(printf '%s\n' "$files" | classify)" = "docs_only=false" ]; then
    printf 'docs_only=false\nreason=code\n'
    exit 0
  fi
  # Rule 2: the same decision as the release job.
  version=$("$(dirname "$0")/../release/next-version.sh" "$head")
  if [ -n "$version" ]; then
    printf 'docs_only=false\nreason=release %s\n' "$version"
  else
    printf 'docs_only=true\nreason=no release\n'
  fi
  exit 0
fi

base=${1:-}
head=${2:-HEAD}
case "$base" in
  "" | 0000000000000000000000000000000000000000)
    echo "docs_only=false"
    exit 0
    ;;
esac
if ! git cat-file -e "${base}^{commit}" 2>/dev/null; then
  echo "docs_only=false"
  exit 0
fi
# Three dots: the changes of the head since the merge base. No rename
# detection: a renamed file shows its old path too.
git diff --no-renames --name-only "$base...$head" | classify
