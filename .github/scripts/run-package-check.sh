#!/usr/bin/env bash
# Build the thread-chart wheel and sdist, install the wheel in a clean venv,
# and exercise both old and new imports plus every CLI.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/test-results/package}"
junit="${JUNIT_OUT:-$root/test-results/package.xml}"
mkdir -p "$results/dist"
checks="$results/checks.json"
rm -f "$checks"
echo '{"checks":[]}' >"$checks"

record() {
  python3 - "$checks" "$1" "$2" "${3:-}" <<'PY'
import json, sys
from pathlib import Path
path, name, status, detail = sys.argv[1:5]
payload = json.loads(Path(path).read_text())
payload["checks"].append({"name": name, "status": status, "detail": detail})
Path(path).write_text(json.dumps(payload, indent=2) + "\n")
PY
}

failed=0
run_check() {
  local name="$1"
  shift
  local log="$results/$(echo "$name" | tr ' /' '--').txt"
  set +e
  "$@" >"$log" 2>&1
  local status=$?
  set -e
  if [[ $status -eq 0 ]]; then
    record "$name" pass "exit 0"
    return 0
  fi
  record "$name" fail "exit $status"
  echo "package check failed: $name" >&2
  cat "$log" >&2 || true
  failed=1
  return 0
}

cd "$root"
"$PY" -m pip install -q build
run_check "build wheel and sdist" "$PY" -m build --outdir "$results/dist"

wheel="$(find "$results/dist" -name 'thread_chart-*.whl' -o -name 'thread-chart-*.whl' | head -n 1)"
sdist="$(find "$results/dist" -name 'thread_chart-*.tar.gz' -o -name 'thread-chart-*.tar.gz' | head -n 1)"
if [[ -n "$wheel" && -f "$wheel" ]]; then
  record "wheel artifact" pass "$wheel"
else
  record "wheel artifact" fail "wheel missing"
  failed=1
fi
if [[ -n "$sdist" && -f "$sdist" ]]; then
  record "sdist artifact" pass "$sdist"
else
  record "sdist artifact" fail "sdist missing"
  failed=1
fi

venv="$results/clean-venv"
rm -rf "$venv"
"$PY" -m venv "$venv"
"$venv/bin/pip" install -q --upgrade pip
if [[ -n "$wheel" && -f "$wheel" ]]; then
  run_check "install built wheel" "$venv/bin/pip" install -q "$wheel"
fi

run_check "import thread_chart" "$venv/bin/python" -c "import thread_chart, thread_chart.cli, thread_chart.loaders.atlas, thread_chart.templates.coverage_job, thread_chart.mcp_server"
run_check "import atlas_kg" "$venv/bin/python" -c "import atlas_kg, atlas_kg.cli, atlas_kg.loaders.atlas, atlas_kg.templates.coverage_job, atlas_kg.mcp_server"
run_check "import atlas_kg.sub" "$venv/bin/python" -c "import atlas_kg.cli"
run_check "from atlas_kg import sub" "$venv/bin/python" -c "from atlas_kg import cli"
run_check "from atlas_kg.sub import name" "$venv/bin/python" -c "from atlas_kg.cli import main"
run_check "module identity" "$venv/bin/python" -c "import atlas_kg.cli, thread_chart.cli, atlas_kg.loaders, thread_chart.loaders, atlas_kg.templates, thread_chart.templates; assert atlas_kg.cli is thread_chart.cli; assert atlas_kg.loaders is thread_chart.loaders; assert atlas_kg.templates is thread_chart.templates"
run_check "python -m atlas_kg.config" "$venv/bin/python" -m atlas_kg.config
run_check "python -m thread_chart.config" "$venv/bin/python" -m thread_chart.config
run_check "atlas-load CLI" "$venv/bin/atlas-load" --help
run_check "atlas-graph-mcp CLI" "$venv/bin/atlas-graph-mcp" --help
run_check "atlas-admin-mcp CLI" "$venv/bin/atlas-admin-mcp" --help
run_check "atlas-tool-card CLI" "$venv/bin/atlas-tool-card" --help
run_check "thread-chart-load CLI" "$venv/bin/thread-chart-load" --help
run_check "thread-chart-graph-mcp CLI" "$venv/bin/thread-chart-graph-mcp" --help
run_check "thread-chart-admin-mcp CLI" "$venv/bin/thread-chart-admin-mcp" --help
run_check "thread-chart-tool-card CLI" "$venv/bin/thread-chart-tool-card" --help
run_check "wheel contains thread_chart data" "$venv/bin/python" -c "from pathlib import Path; import thread_chart.schema_rules as s; p=s.DATA/'atlas-schema.yaml'; assert p.is_file(), p"
run_check "wheel contains both packages" "$venv/bin/python" -c "import atlas_kg, thread_chart; from pathlib import Path; assert Path(thread_chart.__file__).name=='__init__.py'; assert Path(atlas_kg.__file__).name=='__init__.py'"

python3 - "$checks" "$junit" "$failed" <<'PY'
import json, sys, time
import xml.etree.ElementTree as ET
from pathlib import Path
checks = json.loads(Path(sys.argv[1]).read_text())["checks"]
failed = int(sys.argv[3])
suite = ET.Element("testsuite", {
    "name": "package",
    "tests": str(len(checks)),
    "failures": str(sum(1 for c in checks if c["status"] != "pass")),
    "errors": "0",
    "skipped": "0",
    "time": "0",
})
for check in checks:
    case = ET.SubElement(suite, "testcase", {"classname": "package", "name": check["name"], "time": "0"})
    if check["status"] != "pass":
        fail = ET.SubElement(case, "failure", {"message": check.get("detail") or "failed"})
        fail.text = check.get("detail") or ""
path = Path(sys.argv[2])
path.parent.mkdir(parents=True, exist_ok=True)
tree = ET.ElementTree(suite)
ET.indent(tree, space="  ")
tree.write(path, encoding="utf-8", xml_declaration=True)
print(f"wrote {path}: {len(checks) - int(suite.attrib['failures'])} passed, {suite.attrib['failures']} failed")
raise SystemExit(1 if failed else 0)
PY
