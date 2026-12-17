#!/bin/sh
# The user stack of a release: the asset compose.yaml. The template is
# deploy/quickstart/compose.yaml. The release workflow attaches the result to
# each GitHub release, and adds its checksum to checksums.txt. The job
# "quickstart" of CI starts the result with the images of the newest release.
#
#   scripts/release/compose.sh render <server image> <version> <output>
#   scripts/release/compose.sh check <file>
#   scripts/release/compose.sh sdk-node-version <file>
#
# render makes <output> from the template:
#   - The line "image: ${OATHID_SERVER_IMAGE:?...}" gets <server image>. The
#     template must have this line one time. <server image> must have a tag
#     and a digest, for example
#     ghcr.io/oathid/oathid:0.38.0@sha256:<64 hex digits>.
#   - Each other image without a digest gets the digest of its tag. For an
#     image with a tag and a digest, the tag must point to that digest.
#   - Each line "file: <path>" in the top-level "configs" gets the text of the
#     file as "content" (Compose 2.23.1 or a newer version). <path> starts at
#     the folder of the template. Each "$" becomes "$$", thus Compose does not
#     interpolate the text. The first line of a file that is not empty must not
#     start with a space.
#   - The first lines give <version> (no "v", for example 0.38.0).
#   Then render runs check on the result.
# check stops with an error if the file has a variable in an image, an image
# without a tag and a digest, a build, a config with "file", or a bind mount.
# It also stops if the images account-ui and admin-ui do not have the same
# tag: the two images must come from one release of oathid/sdk-node.
# sdk-node-version runs check, and then writes that tag, for example 0.29.1.
#
# The script runs in the root of the repository. OATHID_COMPOSE_TEMPLATE gives
# a different template (the tests use it). The digest of a tag comes from
# "docker buildx imagetools inspect", or from the command in
# OATHID_DIGEST_COMMAND (the tests use it): "$OATHID_DIGEST_COMMAND <image>"
# must write the digest of the image index.
set -eu

usage="usage: compose.sh render <server image> <version> <output> | check <file> | sdk-node-version <file>"

die() {
  echo "compose: $*" >&2
  exit 1
}

# One image reference with a tag and a digest. The name has no "@" and no
# space. The tag obeys the rule of Docker.
pinned_re='^[^@[:space:]]+:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}@sha256:[0-9a-f]{64}$'

# digest_of <image>: writes the digest of the image (of its index for a
# multi-platform image).
digest_of() {
  if [ -n "${OATHID_DIGEST_COMMAND:-}" ]; then
    d=$($OATHID_DIGEST_COMMAND "$1") || die "OATHID_DIGEST_COMMAND failed for $1"
  else
    d=$(docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}') ||
      die "docker buildx imagetools inspect failed for $1"
  fi
  printf '%s\n' "$d" | grep -Eqx 'sha256:[0-9a-f]{64}' || die "$1 has no valid digest (got \"$d\")"
  printf '%s\n' "$d"
}

# image_value <text>: writes the value of an "image:" line, without the
# quotes and the spaces around it.
image_value() {
  printf '%s\n' "$1" | sed -e 's/^[[:space:]]*image:[[:space:]]*//' -e 's/[[:space:]]*$//' -e "s/^[\"']//" -e "s/[\"']\$//"
}

# tag_of <image>: the tag of an image reference, without the digest.
tag_of() {
  ref=${1%%@*}
  printf '%s\n' "${ref##*:}"
}

# check <file>: see the top of this file. It sets sdk_node_version. The
# top-level "configs" can contain the text of a configuration file, thus the
# rules for the services do not apply there.
check() {
  file=$1
  [ -f "$file" ] || die "$file does not exist"
  report=$(awk '
    /^[A-Za-z0-9_.-]+:/ { section = $0; sub(/:.*/, "", section) }
    section == "configs" {
      if ($0 ~ /^    file:/) print "error: line " NR ": a config with \"file\""
      next
    }
    /^[[:space:]]*#/ { next }
    /OATHID_SERVER_IMAGE/ { print "error: line " NR ": the variable OATHID_SERVER_IMAGE" }
    /^[[:space:]]*build:/ { print "error: line " NR ": a build" }
    /^[[:space:]]*-[[:space:]]*["\047]?(\.|\/|~)/ { print "error: line " NR ": a bind mount" }
    /^[[:space:]]*image:[[:space:]]/ { print "image: " $0 }
  ' "$file")
  errors=$(printf '%s\n' "$report" | sed -n 's/^error: //p')
  [ -z "$errors" ] ||
    die "$file must use only published images and inline configs, and no file of the computer:
$errors"
  values=$(printf '%s\n' "$report" | sed -n 's/^image: //p' | while IFS= read -r line; do image_value "$line"; done)
  [ -n "$values" ] || die "$file has no image"
  unpinned=$(printf '%s\n' "$values" | grep -Ev "$pinned_re" || true)
  [ -z "$unpinned" ] || die "$file has images without a tag and a digest:
$unpinned"
  account=$(printf '%s\n' "$values" | grep '^ghcr\.io/oathid/account-ui:' || true)
  admin=$(printf '%s\n' "$values" | grep '^ghcr\.io/oathid/admin-ui:' || true)
  [ -n "$account" ] && [ "$(printf '%s\n' "$account" | wc -l)" -eq 1 ] ||
    die "$file must have the image ghcr.io/oathid/account-ui one time"
  [ -n "$admin" ] && [ "$(printf '%s\n' "$admin" | wc -l)" -eq 1 ] ||
    die "$file must have the image ghcr.io/oathid/admin-ui one time"
  account_tag=$(tag_of "$account")
  admin_tag=$(tag_of "$admin")
  [ "$account_tag" = "$admin_tag" ] ||
    die "account-ui has the tag $account_tag and admin-ui has the tag $admin_tag: use one release of oathid/sdk-node"
  sdk_node_version=$account_tag
}

render() {
  server=$1
  version=$2
  out=$3
  printf '%s\n' "$server" | grep -Eq "$pinned_re" ||
    die "the server image \"$server\" must have a tag and a digest, for example ghcr.io/oathid/oathid:0.38.0@sha256:<digest>"
  printf '%s\n' "$version" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?' ||
    die "the version \"$version\" is not a version without \"v\", for example 0.38.0"
  template=${OATHID_COMPOSE_TEMPLATE:-deploy/quickstart/compose.yaml}
  [ -f "$template" ] || die "the template $template does not exist"
  dir=$(dirname "$template")
  [ -d "$(dirname "$out")" ] || die "the folder of $out does not exist"
  tmp="$out.tmp.$$"
  trap 'rm -f "$tmp"' EXIT
  servers=0
  in_configs=false
  {
    printf '# compose.yaml of OathID %s.\n' "$version"
    printf '# Release: https://github.com/oathid/oathid/releases/tag/v%s\n' "$version"
    printf '# Made from deploy/quickstart/compose.yaml by scripts/release/compose.sh.\n'
    printf '#\n'
    while IFS= read -r line || [ -n "$line" ]; do
      # The top-level key of the line, if the line starts in column 1.
      case "$line" in
        configs:*) in_configs=true ;;
        [A-Za-z0-9_.-]*) in_configs=false ;;
      esac
      # shellcheck disable=SC2016 # The text of the template, not a variable.
      case "$line" in
        *'image: ${OATHID_SERVER_IMAGE:?'*)
          servers=$((servers + 1))
          printf '%simage: %s\n' "${line%%image:*}" "$server"
          continue
          ;;
      esac
      # The line without the spaces at its start.
      trimmed=${line#"${line%%[! ]*}"}
      case "$trimmed" in
        "image: "* | "image:	"*) is_image=true ;;
        *) is_image=false ;;
      esac
      if [ "$is_image" = true ]; then
        value=$(image_value "$line")
        case "$value" in
          *'$'*) die "the image \"$value\" in $template has a variable" ;;
          *@sha256:*)
            want=${value#*@}
            got=$(digest_of "${value%%@*}")
            [ "$got" = "$want" ] || die "the tag of ${value%%@*} points to $got, not to $want"
            printf '%s\n' "$line"
            ;;
          *)
            d=$(digest_of "$value")
            printf '%simage: %s@%s\n' "${line%%image:*}" "$value" "$d"
            ;;
        esac
        continue
      fi
      if [ "$in_configs" = true ] && [ "$line" != "$trimmed" ] && [ "${trimmed#file: }" != "$trimmed" ]; then
        indent=${line%%file:*}
        path=$(printf '%s\n' "$line" | sed -e 's/^[[:space:]]*file:[[:space:]]*//' -e 's/[[:space:]]*$//')
        [ -f "$dir/$path" ] || die "the config file $dir/$path does not exist"
        first=$(grep -v '^[[:space:]]*$' "$dir/$path" | head -n 1)
        case "$first" in
          " "* | "	"*) die "the first line of $dir/$path starts with a space" ;;
        esac
        printf '%scontent: |\n' "$indent"
        awk -v pad="$indent  " '{ gsub(/\$/, "$$"); if ($0 == "") print ""; else print pad $0 }' "$dir/$path"
        continue
      fi
      printf '%s\n' "$line"
    done <"$template"
  } >"$tmp"
  [ "$servers" -eq 1 ] ||
    die "$template must have the line \"image: \${OATHID_SERVER_IMAGE:?...}\" one time (found $servers)"
  check "$tmp"
  mv "$tmp" "$out"
  trap - EXIT
  echo "compose: wrote $out (server $server, oathid/sdk-node $sdk_node_version)" >&2
}

command=${1:-}
case "$command" in
  render)
    [ "$#" -eq 4 ] || die "$usage"
    render "$2" "$3" "$4"
    ;;
  check)
    [ "$#" -eq 2 ] || die "$usage"
    check "$2"
    echo "compose: $2 uses only pinned, published images (oathid/sdk-node $sdk_node_version)" >&2
    ;;
  sdk-node-version)
    [ "$#" -eq 2 ] || die "$usage"
    check "$2"
    printf '%s\n' "$sdk_node_version"
    ;;
  *)
    echo "compose: $usage" >&2
    exit 2
    ;;
esac
