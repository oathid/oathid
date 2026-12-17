#!/bin/sh
# Tests of scripts/release/compose.sh. Each case runs in a new temporary
# folder, with a small template and a fake digest command. A registry and
# Docker are not necessary. The script exits with 1 if a case fails. The
# variable COMPOSE_SCRIPT gives a different script for the tests, for example
# a changed copy that must make a case fail. The last case renders the real
# template of the repository with fake digests.
# shellcheck disable=SC2016 # The single quotes keep the text of a Compose variable.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
script=${COMPOSE_SCRIPT:-$here/compose.sh}
failures=0
cases=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

digest_a=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
digest_b=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
digest_c=sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
digest_s=sha256:5555555555555555555555555555555555555555555555555555555555555555
server="ghcr.io/oathid/oathid:0.38.0@$digest_s"

# The fake digest command: digest_a for the account-ui tag, digest_b for the
# admin-ui tag, digest_c for the sample-web tag, and a digest from the name of
# each other image. FAKE_FAIL names an image that has no digest.
cat >"$tmp/digest" <<'EOF'
#!/bin/sh
if [ -n "${FAKE_FAIL:-}" ] && [ "$1" = "$FAKE_FAIL" ]; then
  echo "no such image: $1" >&2
  exit 1
fi
case "$1" in
  ghcr.io/oathid/account-ui:*) echo sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
  ghcr.io/oathid/admin-ui:*) echo sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb ;;
  ghcr.io/oathid/sample-web:*) echo sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc ;;
  *) printf 'sha256:%s\n' "$(printf '%s' "$1" | cksum | awk '{ printf "%064d", $1 }')" ;;
esac
EOF
chmod +x "$tmp/digest"
export OATHID_DIGEST_COMMAND="$tmp/digest"

# setup: a new folder with a template in stack/compose.yaml and a config file
# in config/app.yaml. The template uses the variables of the case:
# ACCOUNT, ADMIN, SAMPLE (the images of oathid/sdk-node) and EXTRA (more lines
# of the services).
setup() {
  dir=$(mktemp -d "$tmp/case.XXXXXX")
  cd "$dir"
  mkdir stack config
  printf '# The app config.\nkey: ${NOT_FOR_COMPOSE}\n\nlist:\n  - /etc/app/other.yaml\n' >config/app.yaml
  cat >stack/compose.yaml <<EOF
# A test stack.
name: test

x-image: &server
  image: \${OATHID_SERVER_IMAGE:?set OATHID_SERVER_IMAGE}

services:
  db:
    image: postgres:17
  oathid:
    <<: *server
  account-ui:
    image: ${ACCOUNT:-ghcr.io/oathid/account-ui:0.29.1@$digest_a}
  admin-ui:
    image: ${ADMIN:-ghcr.io/oathid/admin-ui:0.29.1@$digest_b}
    configs:
      - source: app
        target: /etc/app.yaml
  sample:
    image: ${SAMPLE:-ghcr.io/oathid/sample-web:0.29.1@$digest_c}
${EXTRA:-}
configs:
  app:
    file: ../config/app.yaml
EOF
  export OATHID_COMPOSE_TEMPLATE="$dir/stack/compose.yaml"
}

# result <name> <status> <status wanted> [<detail>]
result() {
  cases=$((cases + 1))
  if [ "$2" = "$3" ]; then
    printf 'ok   %s\n' "$1"
    return
  fi
  printf 'FAIL %s\n  status %s (want %s)\n  %s\n  stderr: %s\n' "$1" "$2" "$3" "${4:-}" "$(cat "$tmp/stderr")"
  failures=$((failures + 1))
}

# render_case <name> <status wanted>: runs render into out.yaml.
render_case() {
  status=0
  "$script" render "$server" 0.38.0 out.yaml 2>"$tmp/stderr" || status=$?
  [ "$status" -eq 0 ] || status=1
  result "$1" "$status" "$2"
}

# has <name> <fixed text>: out.yaml must contain the line.
has() {
  cases=$((cases + 1))
  if grep -qxF -- "$2" out.yaml; then
    printf 'ok   %s\n' "$1"
    return
  fi
  printf 'FAIL %s\n  out.yaml has no line "%s":\n%s\n' "$1" "$2" "$(cat out.yaml)"
  failures=$((failures + 1))
}

# check_case <name> <file> <status wanted>: runs check on the file.
check_case() {
  status=0
  "$script" check "$2" 2>"$tmp/stderr" || status=$?
  [ "$status" -eq 0 ] || status=1
  result "$1" "$status" "$3"
}

ACCOUNT='' ADMIN='' SAMPLE='' EXTRA=''
setup
render_case "render makes the stack" 0
has "the server image gets the release image" "  image: $server"
has "an image without a digest gets the digest of its tag" "    image: postgres:17@$("$tmp/digest" postgres:17)"
has "a pinned UI image does not change" "    image: ghcr.io/oathid/account-ui:0.29.1@$digest_a"
has "a config file becomes content" "    content: |"
has "the text of the config file is inline" "      list:"
has "each dollar of the config text becomes two dollars" '      key: $${NOT_FOR_COMPOSE}'
has "a line of the config text that looks like a bind mount stays" "        - /etc/app/other.yaml"
has "the first line gives the version" "# compose.yaml of OathID 0.38.0."
cases=$((cases + 1))
if grep -q 'file:' out.yaml || grep -q 'OATHID_SERVER_IMAGE' out.yaml || grep -qE '^ +$' out.yaml ||
  ls out.yaml.tmp.* >/dev/null 2>&1; then
  printf 'FAIL the stack has no file, no variable, no line of spaces and no temporary file\n%s\n' "$(cat out.yaml)"
  failures=$((failures + 1))
else
  printf 'ok   the stack has no file, no variable, no line of spaces and no temporary file\n'
fi
status=0
version=$("$script" sdk-node-version out.yaml 2>"$tmp/stderr") || status=$?
result "sdk-node-version gives the tag of the UI images" "$status:$version" "0:0.29.1"
check_case "check accepts the stack" out.yaml 0

setup
status=0
"$script" render "ghcr.io/oathid/oathid:0.38.0" 0.38.0 out.yaml 2>"$tmp/stderr" || status=$?
[ "$status" -eq 0 ] || status=1
result "a server image without a digest stops render" "$status" 1
status=0
"$script" render "$server" v0.38.0 out.yaml 2>"$tmp/stderr" || status=$?
[ "$status" -eq 0 ] || status=1
result "a version with a v stops render" "$status" 1
cases=$((cases + 1))
if [ -e out.yaml ]; then
  printf 'FAIL a failed render writes no output\n'
  failures=$((failures + 1))
else
  printf 'ok   a failed render writes no output\n'
fi

ADMIN="ghcr.io/oathid/admin-ui:0.30.0@$digest_b"
setup
render_case "UI images of two sdk-node releases stop render" 1
ADMIN=''

SAMPLE="ghcr.io/oathid/sample-web:0.30.0@$digest_c"
setup
render_case "a sample-web image of a different sdk-node release stops render" 1
SAMPLE=''

ACCOUNT="ghcr.io/oathid/account-ui:0.29.1@$digest_b"
setup
render_case "a digest that is not the digest of its tag stops render" 1
ACCOUNT=''

EXTRA='  extra:
    image: ${EXTRA_IMAGE:-busybox:1.37}'
setup
render_case "an image with a variable stops render" 1

EXTRA='  extra:
    image: busybox:1.37'
setup
export FAKE_FAIL=busybox:1.37
render_case "an image without a digest in the registry stops render" 1
unset FAKE_FAIL

EXTRA='  oathid-again:
    <<: *server
  second:
    image: ${OATHID_SERVER_IMAGE:?set OATHID_SERVER_IMAGE}'
setup
render_case "two server image lines stop render" 1

EXTRA='  extra:
    build: .'
setup
render_case "a build stops render" 1

EXTRA='  extra:
    image: busybox:1.37
    volumes:
      - ./data:/data'
setup
render_case "a bind mount stops render" 1
EXTRA=''

setup
sed 's/OATHID_SERVER_IMAGE:?/OTHER_IMAGE:?/' stack/compose.yaml >stack/new.yaml
mv stack/new.yaml stack/compose.yaml
render_case "a template without the server image line stops render" 1

setup
printf '  indented: true\nkey: value\n' >config/app.yaml
render_case "a config file whose first line starts with a space stops render" 1

setup
cat >good.yaml <<EOF
services:
  a:
    image: ghcr.io/oathid/account-ui:0.29.1@$digest_a
  b:
    image: ghcr.io/oathid/admin-ui:0.29.1@$digest_b
  s:
    image: ghcr.io/oathid/sample-web:0.29.1@$digest_c
EOF
check_case "check accepts the three images of one sdk-node release" good.yaml 0
cat good.yaml >bad.yaml
printf '  c:\n    image: postgres:17\n' >>bad.yaml
check_case "check refuses an image without a digest" bad.yaml 1
grep -v sample-web good.yaml | grep -v '^  s:' >bad.yaml
check_case "check refuses a stack without sample-web" bad.yaml 1
cat >bad.yaml <<EOF
services:
  a:
    image: ghcr.io/oathid/account-ui:0.29.1@$digest_a
configs:
  c:
    file: ./c.yaml
EOF
check_case "check refuses a missing admin-ui and a config with file" bad.yaml 1

# The real template of the repository, with fake digests: the result passes
# check. The pinned UI images keep the digests of the template. The CI job
# "quickstart" starts the result with real images.
cd "$root"
unset OATHID_COMPOSE_TEMPLATE
cat >"$tmp/digest-real" <<'EOF'
#!/bin/sh
case "$1" in
  ghcr.io/oathid/*) grep -oF "$1@sha256:" deploy/quickstart/compose.yaml >/dev/null &&
    grep -o "$1@sha256:[0-9a-f]*" deploy/quickstart/compose.yaml | head -n 1 | sed 's/.*@//' ;;
  *) printf 'sha256:%s\n' "$(printf '%s' "$1" | cksum | awk '{ printf "%064d", $1 }')" ;;
esac
EOF
chmod +x "$tmp/digest-real"
export OATHID_DIGEST_COMMAND="$tmp/digest-real"
status=0
"$script" render "$server" 0.38.0 "$tmp/real.yaml" 2>"$tmp/stderr" || status=$?
result "the template of the repository renders" "$status" 0

echo "$cases cases, $failures failures"
[ "$failures" -eq 0 ]
