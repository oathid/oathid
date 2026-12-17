#!/bin/sh
# Examines the cosign signatures of a release with a public key and, by
# default, with the public transparency log Rekor (record 0034). The release
# workflow runs it on the files that it downloads from the published release.
#
#   verify-signatures.sh [--offline] <public key> [<folder>]
#
# The folder (default dist) has checksums.txt with its .sig file, each file
# of checksums.txt, the .sig file of each archive and artifacts.json of
# GoReleaser. Without --offline, it also has the .bundle file of checksums.txt
# and of each archive.
#
# The script examines:
#   1. checksums.txt with checksums.txt.sig.
#   2. Each file of checksums.txt (the archives, the SBOM files and the user
#      stack compose.yaml): the file must be in the folder, with the same
#      SHA-256 checksum.
#   3. Each archive (*.tar.gz) with its .sig file. The folder must have no
#      archive that is not in checksums.txt.
#   4. Each image in artifacts.json (type "Docker Image"), by its digest.
#      The registry must be available. The images of OathID are public. If a
#      registry must have credentials, run docker login first.
# Each item must have a valid signature. If one item has no valid
# signature, the script stops with an error.
#
# Without --offline, each signature must also have its entry in Rekor. For a
# blob, the .bundle file has the proof of the entry, and its signature must be
# the signature of the .sig file. For an image, the signature in the registry
# has the proof. Cosign gets the public key of Rekor from the Sigstore TUF
# repository, thus access to the internet is necessary.
# With --offline, the script examines the signatures with the public key only.
# Use it at an air-gapped site, and for the releases before record 0034: they
# have no log entries.
set -eu

usage="usage: verify-signatures.sh [--offline] <public key> [<folder>]"
tlog=true
key=
dist=
for arg in "$@"; do
  case "$arg" in
    --offline) tlog=false ;;
    -*) echo "verify-signatures: unknown flag $arg. $usage" >&2; exit 2 ;;
    *)
      if [ -z "$key" ]; then
        key=$arg
      elif [ -z "$dist" ]; then
        dist=$arg
      else
        echo "verify-signatures: too many arguments. $usage" >&2
        exit 2
      fi
      ;;
  esac
done
[ -n "$key" ] || { echo "verify-signatures: $usage" >&2; exit 2; }
dist=${dist:-dist}

die() {
  echo "verify-signatures: $*" >&2
  exit 1
}

[ -f "$key" ] || die "the public key $key does not exist"
[ -f "$dist/checksums.txt" ] || die "$dist/checksums.txt does not exist"
[ -f "$dist/artifacts.json" ] || die "$dist/artifacts.json does not exist"

verify_blob() {
  [ -f "$1.sig" ] || die "$1.sig does not exist"
  if [ "$tlog" = false ]; then
    cosign verify-blob --key "$key" --insecure-ignore-tlog=true --signature "$1.sig" "$1" </dev/null
    return
  fi
  [ -f "$1.bundle" ] || die "$1.bundle does not exist. A release before record 0034 has no log entries: use --offline."
  [ "$(cat "$1.sig")" = "$(jq -r .base64Signature "$1.bundle")" ] ||
    die "the signature in $1.bundle is not the signature of $1.sig"
  cosign verify-blob --key "$key" --bundle "$1.bundle" "$1" </dev/null
  echo "Rekor log index of $(basename "$1"): $(jq -r .rekorBundle.Payload.logIndex "$1.bundle")"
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
  if [ "$tlog" = false ]; then
    cosign verify --key "$key" --insecure-ignore-tlog=true "$ref" >/dev/null
    echo "Verified OK: $ref"
  else
    out=$(cosign verify --key "$key" "$ref")
    index=$(printf '%s\n' "$out" | jq -r '[.[].optional.Bundle.Payload.logIndex | tostring] | join(" ")')
    echo "Verified OK: $ref (Rekor log index: $index)"
  fi
done

if [ "$tlog" = true ]; then
  echo "verify-signatures: checksums.txt ($files files), $archives archives and the images have valid signatures and Rekor entries."
else
  echo "verify-signatures: checksums.txt ($files files), $archives archives and the images have valid signatures (no transparency log)."
fi
