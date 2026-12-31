#!/usr/bin/env bash
# Install Chartthread dependencies from the hashed lockfile.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
lock="$root/requirements.txt"
python -m pip install --require-hashes -r "$lock"
python -m pip install --no-deps -e "$root"
echo "hash-enforced install: pip --require-hashes -r requirements.txt"
