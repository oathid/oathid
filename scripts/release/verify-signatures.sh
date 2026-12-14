#!/bin/sh
# Examines the cosign signatures of a release in the dist folder of
# GoReleaser, with a public key and without the transparency log (record
# 0012). The release workflow runs it after GoReleaser signs the release.
#
#   verify-signatures.sh <public key> [<dist folder>]
#
# The script examines:
#   1. checksums.txt with checksums.txt.sig.
#   2. Each archive (*.tar.gz) with its .sig file.
#   3. Each image in artifacts.json (type "Docker Image"), by its digest.
#      The registry must be available, with the credentials of docker login.
# Each item must have a valid signature. If one item has no valid
# signature, the script stops with an error.
set -eu

key=${1:?usage: verify-signatures.sh <public key> [<dist folder>]}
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
  cosign verify-blob --key "$key" --insecure-ignore-tlog=true --signature "$1.sig" "$1"
}

verify_blob "$dist/checksums.txt"

archives=0
for archive in "$dist"/*.tar.gz; do
  [ -f "$archive" ] || continue
  verify_blob "$archive"
  archives=$((archives + 1))
done
[ "$archives" -gt 0 ] || die "no archive in $dist"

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

echo "verify-signatures: checksums.txt, $archives archives and the images have valid signatures."
