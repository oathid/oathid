#!/bin/sh
# Keeps CHANGELOG.md in the format of Keep a Changelog 1.1.0 (record 0022).
#
#   changelog.sh check <base> <head>
#       Fails if the commits in <base>..<head> have a feat, fix or perf commit, or a
#       breaking change, and the range adds no entry in "## [Unreleased]".
#   changelog.sh release <x.y.z> <yyyy-mm-dd>
#       Moves the entries of "## [Unreleased]" to "## [x.y.z] - yyyy-mm-dd" and
#       updates the compare links. Fails if "## [Unreleased]" has no entry.
#   changelog.sh notes <x.y.z>
#       Writes the entries of version x.y.z to stdout, for the release text.
#
# The variable CHANGELOG gives the path of the file (default CHANGELOG.md).
# The commit "docs(changelog): release x.y.z" of the release workflow is not a
# feat, fix or perf commit, thus the check ignores it.
set -eu

file=${CHANGELOG:-CHANGELOG.md}

die() {
  echo "changelog: $*" >&2
  exit 1
}

# The lines between "## [Unreleased]" and the next version heading or link line.
unreleased_entries() {
  awk '
    $0 == "## [Unreleased]" { on = 1; next }
    on && (/^## \[/ || /^\[[^]]+\]: /) { exit }
    on { print }
  '
}

# The subjects of the commits in a range that must have a changelog entry.
relevant_commits() {
  git log --no-merges --format='%s%n%b%n%%%%%%' "$1..$2" | awk '
    BEGIN { first = 1 }
    $0 == "%%%" {
      if (subject != "" && (breaking || subject ~ /^[a-z]+(\([^)]*\))?!:/ || subject ~ /^(feat|fix|perf)(\([^)]*\))?:/)) print subject
      subject = ""; breaking = 0; first = 1; next
    }
    first { subject = $0; first = 0; next }
    /^BREAKING[ -]CHANGE:/ { breaking = 1 }
  '
}

check() {
  [ $# -eq 2 ] || die "usage: changelog.sh check <base> <head>"
  base=$1
  head=$2
  if [ -z "$base" ] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    base=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' "$head" 2>/dev/null ||
      git rev-list --max-parents=0 "$head" | tail -n 1)
  fi
  relevant=$(relevant_commits "$base" "$head")
  if [ -z "$relevant" ]; then
    echo "changelog: no feat, fix, perf or breaking commit in the range. No entry is necessary."
    return 0
  fi
  entries=0
  if git cat-file -e "$head:$file" 2>/dev/null; then
    entries=$(git show "$head:$file" | unreleased_entries | grep -c '^- ' || true)
  fi
  if git diff --quiet "$base" "$head" -- "$file" || [ "$entries" -eq 0 ]; then
    echo "changelog: these commits must have an entry in \"## [Unreleased]\" of $file:" >&2
    printf '%s\n' "$relevant" | sed 's/^/  - /' >&2
    echo "changelog: add the entries under Added, Changed, Deprecated, Removed, Fixed or Security." >&2
    exit 1
  fi
  echo "changelog: $file has $entries unreleased entries for the range."
}

release() {
  [ $# -eq 2 ] || die "usage: changelog.sh release <x.y.z> <yyyy-mm-dd>"
  version=$1
  date=$2
  printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' || die "not a version: $version"
  printf '%s\n' "$date" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' || die "not a date: $date"
  [ -f "$file" ] || die "$file does not exist"
  ! grep -Fq "## [$version]" "$file" || die "$file already has version $version"
  url=$(sed -n 's|^\[Unreleased\]: \(.*\)/compare/.*$|\1|p' "$file" | head -n 1)
  [ -n "$url" ] || die "$file has no line \"[Unreleased]: <repository URL>/compare/...\""
  previous=$(sed -n 's/^## \[\([0-9][^]]*\)\].*$/\1/p' "$file" | head -n 1)
  if [ -n "$previous" ]; then
    link="$url/compare/v$previous...v$version"
  else
    link="$url/releases/tag/v$version"
  fi
  tmp=$(mktemp)
  if ! awk -v version="$version" -v date="$date" -v url="$url" -v link="$link" '
    { line[NR] = $0 }
    END {
      for (i = 1; i <= NR; i++) if (line[i] == "## [Unreleased]") { u = i; break }
      if (!u) { print "changelog: no section \"## [Unreleased]\"" > "/dev/stderr"; exit 2 }
      n = NR + 1
      for (i = u + 1; i <= NR; i++) if (line[i] ~ /^## \[/ || line[i] ~ /^\[[^]]+\]: /) { n = i; break }
      s = u + 1; e = n - 1
      while (s <= e && line[s] ~ /^[[:space:]]*$/) s++
      while (e >= s && line[e] ~ /^[[:space:]]*$/) e--
      for (i = s; i <= e; i++) if (line[i] ~ /^- /) found = 1
      if (!found) { print "changelog: \"## [Unreleased]\" has no entry to release" > "/dev/stderr"; exit 3 }
      for (i = 1; i < u; i++) print line[i]
      print "## [Unreleased]"
      print ""
      print "## [" version "] - " date
      print ""
      for (i = s; i <= e; i++) print line[i]
      print ""
      for (i = n; i <= NR; i++) {
        if (line[i] ~ /^\[Unreleased\]: /) {
          print "[Unreleased]: " url "/compare/v" version "...HEAD"
          print "[" version "]: " link
        } else print line[i]
      }
    }
  ' "$file" >"$tmp"; then
    rm -f "$tmp"
    exit 1
  fi
  mv "$tmp" "$file"
  echo "changelog: released $version in $file."
}

notes() {
  [ $# -eq 1 ] || die "usage: changelog.sh notes <x.y.z>"
  grep -Fq "## [$1]" "$file" || die "$file has no version $1"
  awk -v heading="## [$1]" '
    index($0, heading) == 1 { on = 1; next }
    on && (/^## \[/ || /^\[[^]]+\]: /) { exit }
    on { line[++n] = $0 }
    END {
      s = 1; e = n
      while (s <= e && line[s] ~ /^[[:space:]]*$/) s++
      while (e >= s && line[e] ~ /^[[:space:]]*$/) e--
      for (i = s; i <= e; i++) print line[i]
    }
  ' "$file"
}

command=${1:-}
[ -n "$command" ] || die "usage: changelog.sh check|release|notes ..."
shift
case "$command" in
  check) check "$@" ;;
  release) release "$@" ;;
  notes) notes "$@" ;;
  *) die "unknown command: $command" ;;
esac
