#!/usr/bin/env python3
"""Run the schema and lint checks and write JUnit XML so those results are machine-readable.

  python tools/ci_check.py --suite schema-and-lint --junit test-results/schema-and-lint.xml
"""
from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[1]

SUITES = {
    "schema-and-lint": [
        ("generated-files-match-schema", [sys.executable, str(ROOT / "tools" / "gen_artifacts.py"), "--check"]),
        ("linkml-lint", ["linkml-lint", "--ignore-warnings", str(ROOT / "schema" / "atlas-schema.yaml")]),
    ],
}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", required=True, choices=sorted(SUITES))
    ap.add_argument("--junit", required=True)
    a = ap.parse_args(argv)

    cases = []
    failures = 0
    started = time.time()
    for name, cmd in SUITES[a.suite]:
        t0 = time.time()
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        elapsed = time.time() - t0
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        ok = r.returncode == 0
        if not ok:
            failures += 1
        cases.append((name, elapsed, ok, r.returncode, (r.stdout or "") + (r.stderr or "")))

    suite = ET.Element("testsuite", {
        "name": a.suite,
        "tests": str(len(cases)),
        "failures": str(failures),
        "errors": "0",
        "skipped": "0",
        "time": f"{time.time() - started:.3f}",
    })
    for name, elapsed, ok, code, output in cases:
        case = ET.SubElement(suite, "testcase", {
            "classname": a.suite,
            "name": name,
            "time": f"{elapsed:.3f}",
        })
        if not ok:
            fail = ET.SubElement(case, "failure", {"message": f"exit {code}"})
            fail.text = output[-8000:]
        out = ET.SubElement(case, "system-out")
        out.text = output[-8000:]

    path = pathlib.Path(a.junit)
    path.parent.mkdir(parents=True, exist_ok=True)
    tree = ET.ElementTree(suite)
    ET.indent(tree, space="  ")
    tree.write(path, encoding="utf-8", xml_declaration=True)
    print(f"wrote {path}: {len(cases) - failures} passed, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
