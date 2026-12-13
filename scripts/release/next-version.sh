#!/bin/sh
# Gives the next version from the Conventional Commits since the last tag
# (record 0018). It writes the version (for example v0.2.0) to stdout, or
# nothing if no commit needs a release.
#
#   scripts/release/next-version.sh [<ref>]   (default HEAD)
#
# Rules:
#   - No tag v*.*.* yet: v0.1.0.
#   - Before 1.0: a breaking change or feat gives the next minor version.
#     fix or perf gives the next patch version.
#   - From 1.0: a breaking change gives the next major version, feat the next
#     minor version, fix or perf the next patch version.
#   - Other types (docs, ci, chore and others) give no release.
# A breaking change is "<type>!:" in the subject, or a "BREAKING CHANGE:"
# footer.
set -eu
ref=${1:-HEAD}

last=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' "$ref" 2>/dev/null || true)
if [ -z "$last" ]; then
  echo v0.1.0
  exit 0
fi

bump=none
# One record for each commit. The separator is a line with only "%%%".
messages=$(git log --no-merges --format='%B%n%%%%%%' "$last..$ref")
level() {
  case "$bump:$1" in
    *:major | major:*) bump="major" ;;
    *:minor | minor:*) bump="minor" ;;
    *:patch | patch:*) bump="patch" ;;
  esac
}
subject=""
body_breaking=no
while IFS= read -r line; do
  if [ "$line" = "%%%" ]; then
    if [ -n "$subject" ]; then
      if [ "$body_breaking" = yes ] || printf '%s\n' "$subject" | grep -Eq '^[a-z]+(\([^)]*\))?!:'; then
        level major
      elif printf '%s\n' "$subject" | grep -Eq '^feat(\([^)]*\))?:'; then
        level minor
      elif printf '%s\n' "$subject" | grep -Eq '^(fix|perf)(\([^)]*\))?:'; then
        level patch
      fi
    fi
    subject=""
    body_breaking=no
    continue
  fi
  if [ -z "$subject" ]; then
    subject=$line
  elif printf '%s\n' "$line" | grep -Eq '^BREAKING[ -]CHANGE:'; then
    body_breaking=yes
  fi
done <<MESSAGES
$messages
MESSAGES

[ "$bump" = none ] && exit 0

version=${last#v}
major=${version%%.*}
rest=${version#*.}
minor=${rest%%.*}
patch=${rest#*.}
patch=${patch%%-*}

if [ "$major" -eq 0 ]; then
  # Before 1.0, a breaking change gives the next minor version.
  [ "$bump" = major ] && bump=minor
fi
case "$bump" in
  major) echo "v$((major + 1)).0.0" ;;
  minor) echo "v$major.$((minor + 1)).0" ;;
  patch) echo "v$major.$minor.$((patch + 1))" ;;
esac
