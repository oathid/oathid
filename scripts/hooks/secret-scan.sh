#!/bin/sh
# pre-commit: scan the staged changes for secrets with gitleaks (MIT), if it
# is installed. Without gitleaks, the hook gives a notice and passes.
set -eu
if ! command -v gitleaks >/dev/null 2>&1; then
  echo "pre-commit: gitleaks is not installed. The secret scan did not run." >&2
  exit 0
fi
if gitleaks git --help >/dev/null 2>&1; then
  exec gitleaks git --pre-commit --staged --redact --no-banner
fi
exec gitleaks protect --staged --redact --no-banner
