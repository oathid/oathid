#!/bin/sh
# Examines the cosign signatures of a release with a public key and without
# the transparency log (record 0012). The release workflow runs it on the
# files that it downloads from the published release.
#
#   verify-signatures.sh <public key> [<folder>]
#
# The folder (default dist) has checksums.txt with its .sig file, each file
# of checksums.txt, the .sig file of each archive and artifacts.json of
# GoReleaser.
#
# The script examines:
#   1. checksums.txt with checksums.txt.sig.
#   2. Each file of checksums.txt (the archives and the SBOM files): the file
#      must be in the folder, with the same SHA-256 checksum.
#   3. Each archive (*.tar.gz) with its .sig file. The folder must have no
#      archive that is not in checksums.txt.
#   4. Each image in artifacts.json (type "Docker Image"), by its digest.
#      The registry must be available. The images of OathID are public. If a
#      registry must have credentials, run docker login first.
# Each item must have a valid signature. If one item has no valid
# signature, the script stops with an error.
set -eu

key=${1:?usage: verify-signatures.sh <public key> [<folder>]}
dist=${2:-dist}

die() {
  echo "verify-signatures: $*" >&2
  exit 1
}

[ -f "$key" ] || die "the public key $key does not exist"
[ -f "$dist/checksums.txt" ] || die "$dist/checksums.txt does not exist"
[ -f "$dist/artifacts.json" ] || die "$dist/artifacts.json does not exist"

verify_blob() {
  [ -f "$1.sig" ] || die "$1.sig does not exist"
  cosign verify-blob --key "$key" --insecure-ignore-tlog=true --signature "$1.sig" "$1" </dev/null
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1"
  else
    shasum -a 256 "$1"
  fi | awk '{ print $1 }'
}

verify_blob "$dist/checksums.txt"

files=0
archives=0
while read -r sum name; do
  [ -n "$name" ] || continue
  [ -f "$dist/$name" ] || die "$name is in checksums.txt, but not in $dist"
  [ "$(sha256 "$dist/$name")" = "$sum" ] || die "the SHA-256 checksum of $name is not correct"
  files=$((files + 1))
  case "$name" in
    *.tar.gz)
      verify_blob "$dist/$name"
      archives=$((archives + 1))
      ;;
  esac
done <"$dist/checksums.txt"
[ "$archives" -gt 0 ] || die "checksums.txt has no archive"
for archive in "$dist"/*.tar.gz; do
  [ -f "$archive" ] || continue
  name=$(basename "$archive")
  awk -v name="$name" '$2 == name { found = 1 } END { exit !found }' "$dist/checksums.txt" ||
    die "$name is not in checksums.txt"
done

# One reference for each digest: <image without the tag>@<digest>.
refs=$(jq -r '.[] | select(.type == "Docker Image") |
  (.path | sub(":[^:/]+$"; "")) + "@" + .extra.Digest' "$dist/artifacts.json" | sort -u)
[ -n "$refs" ] || die "no image in $dist/artifacts.json"
for ref in $refs; do
  case "$ref" in
    *@sha256:*) ;;
    *) die "no digest for the image $ref" ;;
  esac
  cosign verify --key "$key" --insecure-ignore-tlog=true "$ref" >/dev/null
  echo "Verified OK: $ref"
done

echo "verify-signatures: checksums.txt ($files files), $archives archives and the images have valid signatures."
