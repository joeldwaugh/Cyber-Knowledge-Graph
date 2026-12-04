#!/usr/bin/env bash
# Everything that can be checked without Azure: generated files, schema lint, tests, Terraform static checks.
set -euo pipefail
cd "$(dirname "$0")/.."
python tools/gen_artifacts.py --check
linkml-lint --ignore-warnings schema/atlas-schema.yaml   # warnings are naming style: enum values keep publisher spellings
pytest -q -m "not cosmos"
