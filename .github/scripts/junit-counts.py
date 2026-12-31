#!/usr/bin/env python3
"""Write counts.json files from downloaded Chartthread JUnit artifacts."""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ci_report", ROOT / "tools/ci_report.py")
ci_report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci_report)


def counts_from_junit(path: Path) -> dict[str, int | str]:
    root = ci_report.ET.parse(path).getroot()
    counts = ci_report._counts(root)
    failed = counts["failed"]
    tests = counts["tests"]
    return {
        "passed": counts["passed"],
        "failed": failed,
        "errors": counts["errors"],
        "skipped": counts["skipped"],
        "total": tests,
        "outcome": "pass" if failed == 0 and tests else "fail",
    }


def find_junit(directory: Path) -> Path | None:
    matches = sorted(directory.rglob("*.xml"))
    return matches[0] if matches else None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts-dir", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--suite", action="append", nargs=2, metavar=("NAME", "DIR"), required=True)
    args = parser.parse_args()
    artifacts = Path(args.artifacts_dir)
    for name, directory in args.suite:
        target = artifacts / directory
        counts_path = target / "counts.json"
        if counts_path.exists():
            continue
        junit = find_junit(target)
        if junit is None:
            continue
        payload = counts_from_junit(junit)
        payload.update({"suite": name, "commit": args.commit})
        counts_path.write_text(json.dumps(payload, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
