#!/usr/bin/env bash
# Resolve this repository's Python extras into a temporary freeze file.
# This is a CI scan input, not a committed lockfile.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
out="${1:-$root/ci-results/python-deps/requirements-resolved.txt}"
mkdir -p "$(dirname "$out")"

venv="${PYTHON_AUDIT_VENV:-$root/.tools/audit-venv}"
python3 -m venv "$venv"
"$venv/bin/pip" install -q --upgrade pip
"$venv/bin/pip" install -q -e "$root[dev]"
"$venv/bin/pip" freeze | grep -v '^-e ' | grep -v '^thread-chart==' | grep -v '^atlas-kg==' | grep -v '^thread-chart @' | grep -v '^atlas-kg @' >"$out"
echo "wrote $out"
