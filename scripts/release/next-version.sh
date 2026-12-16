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
#
# A "Release-As: X.Y.Z" footer in a commit since the last tag gives the
# version X.Y.Z, also for a commit of the type docs or chore. X.Y.Z must be
# the next minor version of the last tag: 0.(m+1).0 before 1.0, X.(m+1).0
# from 1.0 (v0.1.0 without a tag). A footer with a version that is not above
# the last tag (the same version or a lower one) belongs to a release that
# exists. Such a footer has no effect, and the script writes a warning on
# stderr. Each other value stops the script with an error on stderr and exit
# status 1. Examples are a patch version, a major version, the minor version
# after the next one and a value that is not a version. A breaking change from
# 1.0 with a valid footer also stops the script. A footer in a commit before the last tag has no
# effect. Merge commits do not count. Only a git trailer counts as a footer: a
# line of the last paragraph of the message. The name of the footer is not case
# sensitive.
set -eu
ref=${1:-HEAD}

last=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' "$ref" 2>/dev/null || true)
range=$ref
next_minor=0.1.0
if [ -n "$last" ]; then
  range="$last..$ref"
  version=${last#v}
  major=${version%%.*}
  rest=${version#*.}
  minor=${rest%%.*}
  patch=${rest#*.}
  patch=${patch%%-*}
  next_minor="$major.$((minor + 1)).0"
fi

bump=none
# One record for each commit. The separator is a line with only "%%%".
messages=$(git log --no-merges --format='%B%n%%%%%%' "$range")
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

# The Release-As footers. Git reads the trailers of each commit: a line of the
# prose that starts with "Release-As:" is not a footer. One line for each
# commit: the commit SHA, then each Release-As trailer, separated by tabs.
release_as=""
tab=$(printf '\t')
footers=$(git log --no-merges --format='%H%x09%(trailers:key=Release-As,separator=%x09)' "$range")
# footer <commit> <trailer>: a Release-As footer must give the next minor
# version. A footer with a version that is not above the last tag belongs to a
# release that exists. Such a footer has no effect: the script writes a
# warning.
footer() {
  value=$(printf '%s\n' "${2#*:}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
  if [ "$value" = "$next_minor" ]; then
    release_as=$value
    return
  fi
  if [ -n "$last" ] && printf '%s\n' "$value" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
    f_major=${value%%.*}
    f_rest=${value#*.}
    f_minor=${f_rest%%.*}
    f_patch=${f_rest#*.}
    if [ "$f_major" -lt "$major" ] ||
      { [ "$f_major" -eq "$major" ] && [ "$f_minor" -lt "$minor" ]; } ||
      { [ "$f_major" -eq "$major" ] && [ "$f_minor" -eq "$minor" ] && [ "$f_patch" -le "$patch" ]; }; then
      echo "next-version: warning: the footer \"Release-As: $value\" of commit $1 is not above the last tag $last. It has no effect." >&2
      return
    fi
  fi
  echo "next-version: the footer \"Release-As: $value\" of commit $1 is not valid." >&2
  echo "  Release-As must give the next minor version of the last tag ${last:-(none)}: $next_minor." >&2
  exit 1
}
set -f
while IFS= read -r record; do
  sha=${record%%"$tab"*}
  trailers=${record#*"$tab"}
  [ "$trailers" != "$record" ] && [ -n "$trailers" ] || continue
  old_ifs=$IFS
  IFS=$tab
  for trailer in $trailers; do
    IFS=$old_ifs
    footer "$sha" "$trailer"
  done
  IFS=$old_ifs
done <<FOOTERS
$footers
FOOTERS
set +f

if [ -z "$last" ]; then
  echo v0.1.0
  exit 0
fi

if [ -n "$release_as" ]; then
  if [ "$bump" = major ] && [ "$major" -ne 0 ]; then
    echo "next-version: a breaking change since $last needs the next major version, not \"Release-As: $release_as\"." >&2
    exit 1
  fi
  echo "v$release_as"
  exit 0
fi

[ "$bump" = none ] && exit 0

if [ "$major" -eq 0 ]; then
  # Before 1.0, a breaking change gives the next minor version.
  [ "$bump" = major ] && bump=minor
fi
case "$bump" in
  major) echo "v$((major + 1)).0.0" ;;
  minor) echo "v$major.$((minor + 1)).0" ;;
  patch) echo "v$major.$minor.$((patch + 1))" ;;
esac
