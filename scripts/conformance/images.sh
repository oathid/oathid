#!/bin/sh
# Gets the third-party images of the OpenID conformance job before run.sh starts
# the stack. The CI job "conformance" (.github/workflows/ci.yml) uses this
# script. If the job cannot get the suite images from their registry, it must
# continue with the images in the Actions cache.
#
#   scripts/conformance/images.sh key
#   scripts/conformance/images.sh prepare DIR OVERRIDE
#
# The images and their digests are only in scripts/conformance/compose.yaml.
# The script reads each "image:" line that has a digest. A service without a
# digest is built from this repository.
#
# key      Writes the cache key of the cached images. These items are part of
#          the key:
#          - The references of the cached images.
#          - The CPU architecture.
#          - The version of Docker Engine and its storage driver. A different
#            Docker can possibly not read the tarball.
#          Change "v1" in the key when the content of DIR changes.
# prepare  Gets the images:
#          - An image of Docker Hub: a pull by digest. The cache does not keep
#            it.
#          - An image of a different registry (for example registry.gitlab.com)
#            is a cached image. If DIR has the tarball of the cached images,
#            "docker load" reads it. If not, a pull by digest gets each cached
#            image, and "docker save" writes the tarball into DIR.
#          Each pull has 3 retries, after 10 s, 30 s and 90 s. The CI job keeps
#          DIR in the Actions cache. The images go to no registry.
#
#          Then the script writes the compose file OVERRIDE, with the image ID
#          of each cached image. Give OVERRIDE to run.sh in
#          CONFORMANCE_COMPOSE_OVERRIDE. After "docker load", Docker does not
#          find the image by its reference with the digest (Docker Engine 28
#          and 29). Thus, without OVERRIDE, compose starts a pull.
#
# Environment variables:
#   CONFORMANCE_PULL_DELAYS: the wait times in seconds before the retries. The
#     default is "10 30 90". A test can set shorter times.
set -eu
export LC_ALL=C

compose_file=$(dirname "$0")/compose.yaml

fail() {
	echo "images.sh: $*" >&2
	exit 1
}

# Writes "service reference" for each image of compose_file that has a digest.
# In compose_file, the name of a service has an indent of 2 spaces. Its
# "image:" line has an indent of 4 spaces. The script stops if it does not find
# each digest of the file.
images() {
	list=$(awk '
		/^services:/ { in_services = 1; next }
		/^[^ #]/ { in_services = 0 }
		in_services && /^  [A-Za-z0-9_.-]+:[ \t]*(#.*)?$/ { service = $1; sub(/:$/, "", service) }
		in_services && /^    image:[ \t]/ {
			ref = $0
			sub(/^    image:[ \t]*/, "", ref)
			sub(/[ \t]+#.*$/, "", ref)
			gsub(/["\047]/, "", ref)
			sub(/[ \t]+$/, "", ref)
			if (ref ~ /@sha256:[0-9a-f]+$/) print service, ref
		}
	' "$compose_file")
	[ "$(echo "$list" | grep -c '@sha256:')" = "$(grep -c '@sha256:' "$compose_file")" ] ||
		fail "$compose_file has a digest that the script cannot read"
	echo "$list"
}

# Returns 0 if the image reference $1 is on Docker Hub.
on_docker_hub() {
	case $1 in
	docker.io/* | index.docker.io/* | registry-1.docker.io/*) return 0 ;;
	esac
	first=${1%%/*}
	case $first in
	"$1") return 0 ;; # No "/": an official image, for example postgres.
	*.* | *:* | localhost) return 1 ;;
	*) return 0 ;;
	esac
}

# Reads the lines of images() and writes the lines of the cached images.
cached() {
	while read -r service ref; do
		on_docker_hub "$ref" || echo "$service $ref"
	done
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum | cut -d' ' -f1
	else
		shasum -a 256 | cut -d' ' -f1
	fi
}

# Pulls the image $1. After a failure, it waits and pulls again.
pull() {
	attempt=1
	# The last word is empty: no wait after the last attempt.
	for delay in ${CONFORMANCE_PULL_DELAYS:-10 30 90} ""; do
		if docker pull --quiet "$1"; then
			return 0
		fi
		if [ -z "$delay" ]; then
			break
		fi
		echo "The pull of $1 failed (attempt $attempt). The next attempt starts in $delay s." >&2
		sleep "$delay"
		attempt=$((attempt + 1))
	done
	echo "::error::The pull of $1 failed $attempt times."
	return 1
}

# Loads the tarball $1. Returns 0 if the list $2 ("reference image-ID") has
# each cached image, and if each image ID is in Docker after the load.
load() {
	docker load --input "$1" || return 1
	[ "$(cut -d' ' -f1 "$2" | sort)" = "$(echo "$cached_list" | cut -d' ' -f2 | sort)" ] || return 1
	while read -r ref id; do
		docker image inspect "$id" >/dev/null || return 1
	done <"$2"
}

key() {
	all_list=$(images)
	refs=$(echo "$all_list" | cached | cut -d' ' -f2 | sort)
	[ -n "$refs" ] || fail "$compose_file has no image for the cache"
	version=$(docker version --format '{{.Server.Version}}')
	driver=$(docker info --format '{{.Driver}}')
	echo "conformance-images-v1-$(uname -m)-docker-$version-$driver-$(echo "$refs" | sha256)"
}

prepare() {
	dir=$1
	override=$2
	tarball=$dir/images.tar
	ids=$dir/images.txt
	all_list=$(images)
	cached_list=$(echo "$all_list" | cached)
	[ -n "$cached_list" ] || fail "$compose_file has no image for the cache"
	mkdir -p "$dir"

	while read -r service ref; do
		if on_docker_hub "$ref" && ! docker image inspect "$ref" >/dev/null 2>&1; then
			pull "$ref"
		fi
	done <<EOF
$all_list
EOF

	if [ -f "$tarball" ] && [ -f "$ids" ] && load "$tarball" "$ids"; then
		echo "The cached images are loaded from $tarball."
	else
		if [ -f "$tarball" ]; then
			echo "::warning::The tarball of the cached images is not usable. The script pulls the images again."
		fi
		rm -f "$tarball" "$ids"
		: >"$ids.new"
		while read -r service ref; do
			pull "$ref"
			id=$(docker image inspect --format '{{.Id}}' "$ref")
			echo "$ref $id" >>"$ids.new"
		done <<EOF
$cached_list
EOF
		# shellcheck disable=SC2046 # One argument for each image.
		docker save --output "$tarball" $(cut -d' ' -f1 "$ids.new")
		mv "$ids.new" "$ids"
		echo "The cached images are saved in $tarball ($(du -k "$tarball" | cut -f1) KiB)."
	fi

	echo "# Written by scripts/conformance/images.sh: the image ID of each cached image." >"$override.new"
	echo "services:" >>"$override.new"
	while read -r service ref; do
		id=$(awk -v r="$ref" '$1 == r { print $2 }' "$ids")
		[ -n "$id" ] || fail "$ids has no image ID for $ref"
		printf '  %s:\n    image: %s\n' "$service" "$id" >>"$override.new"
	done <<EOF
$cached_list
EOF
	mv "$override.new" "$override"
}

case ${1:-} in
key)
	[ $# -eq 1 ] || fail "usage: $0 key"
	key
	;;
prepare)
	[ $# -eq 3 ] || fail "usage: $0 prepare DIR OVERRIDE"
	prepare "$2" "$3"
	;;
*)
	fail "usage: $0 key | prepare DIR OVERRIDE"
	;;
esac
