#!/bin/sh
# Runs the OpenID conformance suite against oathid in Docker: the Basic OP and
# the Config OP plans. The CI job "conformance" and a local run use this script.
#
#   scripts/conformance/run.sh
#
# The stack is in scripts/conformance/compose.yaml. The script does these steps:
#   1. It makes a master key and an admin key for this run only.
#   2. It starts the stack.
#   3. It makes the tenant and the clients ("driver setup").
#   4. It runs the plans ("driver run").
#   5. It removes the stack.
#
# The file scripts/conformance/expected.txt gives the cause of each expected
# warning, failure, skip and review.
#
# Environment variables:
#   CONFORMANCE_OUT: the folder for the exports and the logs. The default is
#     conformance-results.
#   CONFORMANCE_KEEP: 1 keeps the stack after the run. Use it to examine the
#     results in the UI of the suite at https://localhost:8443.
#   CONFORMANCE_ONLY: a pattern. The script runs only the matching modules.
#   CONFORMANCE_COMPOSE_OVERRIDE: the path (without spaces) of a compose file
#     that the script adds to compose.yaml. The CI job gives the file of
#     scripts/conformance/images.sh: the image IDs of the cached images.
set -eu
set -f # The plan names have brackets: no file name expansion.
cd "$(git rev-parse --show-toplevel)"

out=${CONFORMANCE_OUT:-conformance-results}
compose="docker compose -f scripts/conformance/compose.yaml"
if [ -n "${CONFORMANCE_COMPOSE_OVERRIDE:-}" ]; then
	compose="$compose -f $CONFORMANCE_COMPOSE_OVERRIDE"
fi
plans='oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client] oidcc-config-certification-test-plan'

work=$(mktemp -d)
cleanup() {
	status=$?
	$compose logs --no-color --timestamps >"$out/compose.log" 2>&1 || true
	if [ "${CONFORMANCE_KEEP:-}" = 1 ]; then
		# The kept stack uses the master key. The admin key and the configuration
		# let you use the Admin API and run "driver run" again.
		echo "$OATHID_DEV_ADMIN_KEY" >"$work/admin.key"
		echo "The stack runs. The master key, the admin key and the configuration are in $work."
	else
		$compose down --volumes --remove-orphans >/dev/null 2>&1 || true
		rm -rf "$work"
	fi
	exit "$status"
}
trap cleanup EXIT
# A cancelled CI job sends a signal. Exit, so that the cleanup runs.
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$out"

head -c 32 /dev/urandom | base64 >"$work/master.key"
chmod 0444 "$work/master.key"
OATHID_MASTER_KEY="$work/master.key"
OATHID_DEV_ADMIN_KEY="oak_conformance_$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
export OATHID_MASTER_KEY OATHID_DEV_ADMIN_KEY

# A stack of an earlier run with CONFORMANCE_KEEP=1 has different keys: remove it.
$compose down --volumes --remove-orphans >/dev/null 2>&1 || true
$compose up --detach --build --quiet-pull
go run ./scripts/conformance/driver setup -out "$work/config.json"
# shellcheck disable=SC2086 # One argument for each plan.
go run ./scripts/conformance/driver run -config "$work/config.json" \
	-expected scripts/conformance/expected.txt -out "$out" -module-timeout 2m \
	-only "${CONFORMANCE_ONLY:-}" $plans
