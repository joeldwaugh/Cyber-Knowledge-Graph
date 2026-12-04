#!/usr/bin/env bash
# Download the pinned public framework files, build every shelf and check cross-shelf references.
# Output goes to .cache/sources/ and out/ (both git-ignored; safe to delete and rebuild).
set -euo pipefail
cd "$(dirname "$0")/.."
python tools/fetch_sources.py
atlas-load build all --out out
atlas-load verify --out out
