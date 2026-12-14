#!/bin/sh
# Keeps CHANGELOG.md in the format of Keep a Changelog 1.1.0 (records 0022 and
# 0026). Each change for the users has a fragment: a file in changelog.d/. The
# release moves the fragments into CHANGELOG.md.
#
# A fragment has the name <section>-<slug>.md. The section is added, changed,
# deprecated, removed, fixed or security. The slug has lowercase letters,
# digits and hyphens. The text is one or more Markdown list items: each line
# starts with "- " (a new item) or with two spaces (the next line of the item
# above). An empty line between two lines is not permitted.
# changelog.d/README.md tells the format. It is not a fragment.
#
#   changelog.sh check <base> <head>
#       Fails if one of these conditions occurs:
#       - The commits in <base>..<head> have a feat, fix or perf commit, or a
#         breaking change, and the range adds no fragment.
#       - A file in changelog.d/ at <head> is not README.md and is not a
#         correct fragment.
#       - The range changes a released section of CHANGELOG.md.
#       - "## [Unreleased]" is missing, or it has a line that is not a
#         subsection heading of Keep a Changelog or a list item.
#       The check compares <base> with the result of the merge of <head> into
#       <base>, thus with the state that main gets from the merge. The commits
#       of the range are the commits of <head> that <base> does not have. If
#       the range has a release commit, the check starts at the newest release
#       commit: that commit moved the fragments and the entries of the commits
#       before it to a released section. A release commit has the subject
#       "docs(changelog): release x.y.z" and the author of the release
#       workflow (RELEASE_AUTHOR). A commit of a person with that subject is
#       not a release commit.
#   changelog.sh release <x.y.z> <yyyy-mm-dd>
#       Moves the entries of "## [Unreleased]" and all fragments to
#       "## [x.y.z] - yyyy-mm-dd", in the order of Keep a Changelog. Deletes
#       the fragments and updates the compare links. Fails if there is no
#       entry and no fragment.
#   changelog.sh notes <x.y.z>
#       Writes the entries of version x.y.z to stdout, for the release text.
#
# TRANSITION (record 0026): until 2026-12-31, an entry under "## [Unreleased]"
# of CHANGELOG.md also passes the check, in place of a fragment. Thus the pull
# requests that were open before the change to fragments can merge. The
# release moves these entries too. After 2026-12-31, remove this form (search
# for TRANSITION).
#
# The variable CHANGELOG gives the path of the file (default CHANGELOG.md).
# The variable RELEASE_AUTHOR gives the email of the author of the release
# commits (default: the email of github-actions[bot]).
# The variable FRAGMENTS gives the directory of the fragments (default
# changelog.d). Run the script from the root of the repository. The commit
# "docs(changelog): release x.y.z" of the release workflow is not a feat, fix
# or perf commit, thus the check ignores it.
set -eu

file=${CHANGELOG:-CHANGELOG.md}
dir=${FRAGMENTS:-changelog.d}
release_author=${RELEASE_AUTHOR:-41898282+github-actions[bot]@users.noreply.github.com}
sections="added changed deprecated removed fixed security"
name_pattern='^(added|changed|deprecated|removed|fixed|security)-[a-z0-9]+(-[a-z0-9]+)*\.md$'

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

# The released part of a changelog: all lines from the first version heading
# to the end, but not the link "[Unreleased]: ...".
released_part() {
  awk '
    /^## \[/ && $0 != "## [Unreleased]" { on = 1 }
    on && !/^\[Unreleased\]: / { print }
  '
}

# Fails if "## [Unreleased]" is missing, or if it has a line that is not a
# subsection heading of Keep a Changelog, a list item or the next line of a
# list item. Empty lines are permitted.
valid_unreleased() {
  awk '
    $0 == "## [Unreleased]" { found = 1; on = 1; next }
    on && (/^## \[/ || /^\[[^]]+\]: /) { on = 0 }
    !on { next }
    /^[[:space:]]*$/ { next }
    /^### (Added|Changed|Deprecated|Removed|Fixed|Security)$/ { heading = 1; item = 0; next }
    heading && /^- [^[:space:]]/ { item = 1; next }
    item && /^  / { next }
    { print "changelog: incorrect line under \"## [Unreleased]\": " $0 > "/dev/stderr"; bad = 1 }
    END {
      if (!found) print "changelog: the heading \"## [Unreleased]\" is missing" > "/dev/stderr"
      exit (bad || !found)
    }
  '
}

# Fails if the text of a fragment (stdin) is not one or more list items.
# Empty lines after the last item are permitted. Windows line ends are not.
valid_fragment_text() {
  awk '
    /\r$/ { bad = 1 }
    /^[[:space:]]*$/ { if (items) gap = 1; else bad = 1; next }
    gap { bad = 1 }
    /^- [^[:space:]]/ { items++; next }
    items && /^  / { next }
    { bad = 1 }
    END { exit (bad || !items) }
  '
}

valid_fragment_name() {
  printf '%s\n' "$1" | grep -Eq "$name_pattern"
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

# The changelog at a commit, or nothing if the commit has no changelog.
changelog_at() {
  git show "$1:$file" 2>/dev/null || true
}

check() {
  [ $# -eq 2 ] || die "usage: changelog.sh check <base> <head>"
  base=$1
  head=$2
  if [ -z "$base" ] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    base=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' "$head" 2>/dev/null ||
      git rev-list --max-parents=0 "$head" | tail -n 1)
  fi
  merge_base=$(git merge-base "$base" "$head") || die "$base and $head have no merge base"
  # The check compares two states: "before" and "after". "after" is the
  # result of the merge of <head> into <base> (git merge-tree), thus the
  # state that main gets from the merge. A merge without a conflict can put a
  # line of <head> in a section that a release commit on <base> released.
  # The check finds that line in "after". "before" is <base>.
  # A release commit in <head> that <base> does not have moved the fragments
  # and the entries of the commits before it to a released section. Thus
  # "before" is the newest such release commit, if there is one.
  newest_release=$(git log --topo-order --format='%H %ae %s' "$merge_base..$head" |
    awk -v author="$release_author" '
      $2 == author && $3 == "docs(changelog):" && $4 == "release" && $5 ~ /^[0-9]+\.[0-9]+\.[0-9]+/ && NF == 5 { print $1; exit }
    ')
  start=${newest_release:-$base}
  before=$start
  if merged=$(git merge-tree --write-tree "$base" "$head" 2>/dev/null); then
    after=$(printf '%s\n' "$merged" | head -n 1)
  else
    # A conflict, or a git without merge-tree --write-tree (before 2.38):
    # compare <head> with the merge base.
    echo "changelog: warning: no merge of $head into $base without a conflict. The check examines $head only." >&2
    after=$head
    before=${newest_release:-$merge_base}
  fi
  errors=0

  # 1. Each file in the fragment directory is README.md or a correct fragment.
  fragments=$(git ls-tree -r --full-name --name-only "$after" -- "$dir/")
  if [ -n "$fragments" ]; then
    while IFS= read -r path; do
      [ "$path" != "$dir/README.md" ] || continue
      if ! valid_fragment_name "${path#"$dir/"}"; then
        echo "changelog: $path has an incorrect name. Use $dir/<section>-<slug>.md, for example $dir/added-totp-second-factor.md." >&2
        errors=$((errors + 1))
      elif ! git show "$after:$path" | valid_fragment_text; then
        echo "changelog: $path must have list items only. Start each line with \"- \" or with two spaces, with no empty line between two lines." >&2
        errors=$((errors + 1))
      fi
    done <<EOF
$fragments
EOF
  fi

  # 2. The range does not change a released section.
  if [ "$(changelog_at "$before" | released_part)" != "$(changelog_at "$after" | released_part)" ]; then
    echo "changelog: the range changes a released section of $file. Only the release workflow changes these sections." >&2
    echo "changelog: if a release occurred after the start of the branch, move the entry to a fragment in $dir/." >&2
    errors=$((errors + 1))
  fi

  # 3. "## [Unreleased]" exists and has only entries.
  if git cat-file -e "$after:$file" 2>/dev/null && ! changelog_at "$after" | valid_unreleased; then
    errors=$((errors + 1))
  fi

  # 4. A feat, fix, perf or breaking commit needs a fragment.
  relevant=$(relevant_commits "$start" "$head")
  if [ -z "$relevant" ]; then
    echo "changelog: no feat, fix, perf or breaking commit in the range. No fragment is necessary."
  else
    added=0
    while IFS= read -r path; do
      case "$path" in "$dir"/*) ;; *) continue ;; esac
      if valid_fragment_name "${path#"$dir/"}"; then added=$((added + 1)); fi
    done <<EOF
$(git diff --no-renames --diff-filter=A --name-only "$before" "$after" -- "$dir/")
EOF
    # TRANSITION (record 0026): until 2026-12-31, an entry under
    # "## [Unreleased]" of CHANGELOG.md also passes.
    entries=0
    if [ "$(changelog_at "$before" | unreleased_entries)" != "$(changelog_at "$after" | unreleased_entries)" ]; then
      entries=$(changelog_at "$after" | unreleased_entries | grep -c '^- ' || true)
    fi
    if [ "$added" -gt 0 ]; then
      echo "changelog: the range adds $added fragments in $dir/."
    elif [ "$entries" -gt 0 ]; then
      echo "changelog: warning: the range has entries under \"## [Unreleased]\" of $file. This form is accepted until 2026-12-31. Use a fragment in $dir/." >&2
    else
      echo "changelog: these commits must have a fragment in $dir/:" >&2
      printf '%s\n' "$relevant" | sed 's/^/  - /' >&2
      echo "changelog: add a file $dir/<section>-<slug>.md with one or more list items. The section is added, changed, deprecated, removed, fixed or security. Read $dir/README.md." >&2
      errors=$((errors + 1))
    fi
  fi

  [ "$errors" -eq 0 ] || exit 1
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
  valid_unreleased <"$file" || die "correct \"## [Unreleased]\" of $file before the release"
  # The fragments, in the order of their names. Each other file stops the
  # release, but not README.md.
  fragments=""
  if [ -d "$dir" ]; then
    list=$(find "$dir" -mindepth 1 -maxdepth 1 | LC_ALL=C sort)
    while IFS= read -r path; do
      [ -n "$path" ] && [ "$path" != "$dir/README.md" ] || continue
      if ! valid_fragment_name "${path#"$dir/"}" || [ ! -f "$path" ]; then die "$path is not a fragment"; fi
      valid_fragment_text <"$path" || die "$path must have list items only"
      fragments="$fragments $path"
    done <<EOF
$list
EOF
  fi
  previous=$(sed -n 's/^## \[\([0-9][^]]*\)\].*$/\1/p' "$file" | head -n 1)
  if [ -n "$previous" ]; then
    link="$url/compare/v$previous...v$version"
  else
    link="$url/releases/tag/v$version"
  fi
  tmp=$(mktemp)
  # The changelog is the first file, the fragments follow. Each subsection
  # has the entries of "## [Unreleased]" first, then the fragments.
  # shellcheck disable=SC2086 # The names of the fragments have no spaces.
  if ! awk -v version="$version" -v date="$date" -v url="$url" -v link="$link" \
    -v sections="$sections" -v changelog="$file" '
    FILENAME == changelog { line[++nr] = $0; next }
    {
      key = FILENAME
      sub(/.*\//, "", key)
      sub(/-.*/, "", key)
      if ($0 !~ /^[[:space:]]*$/) { text[key] = text[key] $0 "\n"; found = 1 }
    }
    END {
      for (i = 1; i <= nr; i++) if (line[i] == "## [Unreleased]") { u = i; break }
      if (!u) { print "changelog: no section \"## [Unreleased]\"" > "/dev/stderr"; exit 2 }
      n = nr + 1
      for (i = u + 1; i <= nr; i++) if (line[i] ~ /^## \[/ || line[i] ~ /^\[[^]]+\]: /) { n = i; break }
      # The entries of "## [Unreleased]" (TRANSITION, record 0026).
      for (i = u + 1; i < n; i++) {
        if (line[i] ~ /^### /) { key = tolower(substr(line[i], 5)); continue }
        if (line[i] ~ /^[[:space:]]*$/) continue
        old[key] = old[key] line[i] "\n"
        found = 1
      }
      if (!found) { print "changelog: no entry and no fragment to release" > "/dev/stderr"; exit 3 }
      for (i = 1; i < u; i++) print line[i]
      print "## [Unreleased]"
      print ""
      print "## [" version "] - " date
      print ""
      count = split(sections, order, " ")
      for (k = 1; k <= count; k++) {
        key = order[k]
        if (old[key] text[key] == "") continue
        print "### " toupper(substr(key, 1, 1)) substr(key, 2)
        print ""
        printf "%s", old[key] text[key]
        print ""
      }
      for (i = n; i <= nr; i++) {
        if (line[i] ~ /^\[Unreleased\]: /) {
          print "[Unreleased]: " url "/compare/v" version "...HEAD"
          print "[" version "]: " link
        } else print line[i]
      }
    }
  ' "$file" $fragments >"$tmp"; then
    rm -f "$tmp"
    exit 1
  fi
  mv "$tmp" "$file"
  # shellcheck disable=SC2086 # The names of the fragments have no spaces.
  [ -z "$fragments" ] || rm -f $fragments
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
