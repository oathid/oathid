#!/bin/sh
# pre-commit and CI: the repository contains no JavaScript files (records
# 0015 and 0016). The check fails if git tracks a file that ends in .js, .mjs
# or .cjs. The index includes the staged files.
#
#   scripts/hooks/no-js-files.sh
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
files=$(git ls-files -- '*.js' '*.mjs' '*.cjs')
if [ -n "$files" ]; then
  echo "The repository must not contain JavaScript files. Use Go, POSIX shell or TypeScript:" >&2
  printf '%s\n' "$files" | sed 's/^/  /' >&2
  exit 1
fi
