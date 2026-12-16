#!/bin/sh
# CI: classify a change. It prints "docs_only=true" if each changed file is
# documentation, else "docs_only=false". CI skips the Go build, the tests,
# the image build and the conformance suite for a change that is only
# documentation.
#
#   scripts/hooks/classify-change.sh <base sha> <head sha>
#   scripts/hooks/classify-change.sh --since-release <head sha>
#   scripts/hooks/classify-change.sh --files < list of paths
#
# <base sha> <head sha> (a pull request): the changes of the head since the
# merge base. Without a base (for example, a manual run), the result is
# "docs_only=false".
#
# --since-release (a push to main): the changes of the head since the last
# release tag vX.Y.Z that is an ancestor of the head. Thus a push of
# documentation after code that no release has gives "docs_only=false", and
# the run that releases that code runs all jobs. Code that makes no release
# (for example, a refactor commit) also counts: until the next release, each
# push runs all jobs. No change since the tag (for example, the release
# commit) gives "docs_only=true". Without a tag, the result is
# "docs_only=false". A second line "since_tag=<tag>" gives the tag, or no
# value without a tag. If the head is not a commit, the script stops with an
# error.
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

if [ "${1:-}" = "--since-release" ]; then
  head=${2:-HEAD}
  if ! git cat-file -e "${head}^{commit}" 2>/dev/null; then
    echo "classify-change: $head is not a commit" >&2
    exit 1
  fi
  tag=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' "$head" 2>/dev/null || true)
  if [ -z "$tag" ]; then
    echo "docs_only=false"
  else
    # An error of git diff stops the script (set -e). No rename detection:
    # a renamed file shows its previous path too.
    files=$(git diff --no-renames --name-only "refs/tags/$tag" "$head")
    if [ -z "$files" ]; then
      echo "docs_only=true"
    else
      printf '%s\n' "$files" | classify
    fi
  fi
  echo "since_tag=$tag"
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
