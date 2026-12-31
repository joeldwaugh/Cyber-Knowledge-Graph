#!/usr/bin/env bash
# Emit the hashed lockfile pins as a freeze file for OSV-Scanner and pip-audit.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
out="${1:-$root/ci-results/python-deps/requirements-resolved.txt}"
mkdir -p "$(dirname "$out")"
python3 - "$root/requirements.txt" "$out" << 'PY'
import sys
from pathlib import Path
src, dest = Path(sys.argv[1]), Path(sys.argv[2])
pins = []
for line in src.read_text().splitlines():
    if line[:1].isalnum() and "==" in line:
        pins.append(line.split()[0])
dest.write_text("\n".join(pins) + "\n")
PY
echo "wrote $out from requirements.txt"
