#!/usr/bin/env python3
"""Write counts.json files from downloaded Chartthread JUnit artifacts."""
from __future__ import annotations

import argparse
import json
import xml.etree.ElementTree as ET
from pathlib import Path


def counts_from_junit(path: Path) -> dict[str, int]:
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite")) or [root]
    tests = failures = errors = skipped = 0
    for suite in suites:
        tests += int(suite.attrib.get("tests", 0))
        failures += int(suite.attrib.get("failures", 0))
        errors += int(suite.attrib.get("errors", 0))
        skipped += int(suite.attrib.get("skipped", 0))
    passed = max(tests - failures - errors - skipped, 0)
    failed = failures + errors
    return {
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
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
