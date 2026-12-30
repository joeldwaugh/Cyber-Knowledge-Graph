#!/usr/bin/env python3
"""Write a GitHub job summary from JUnit XML and fail if the suite did not really run.

Used by .github/workflows/ci.yml. Local runs can call it too:

  python tools/ci_report.py --suite unit-tests --junit test-results/unit-tests.xml
"""
from __future__ import annotations

import argparse
import os
import pathlib
import sys
import xml.etree.ElementTree as ET


def _counts(root: ET.Element) -> dict[str, int]:
    suites = []
    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = list(root.findall("testsuite"))
        if not suites:
            suites = [root]
    else:
        raise SystemExit(f"unrecognised JUnit root element: {root.tag}")

    tests = failures = errors = skipped = 0
    for s in suites:
        tests += int(s.attrib.get("tests", 0))
        failures += int(s.attrib.get("failures", 0))
        errors += int(s.attrib.get("errors", 0))
        skipped += int(s.attrib.get("skipped", 0))
        # Nested suites: pytest usually flattens, but count children if the parent has no tests attr.
        if "tests" not in s.attrib:
            for child in s.findall("testsuite"):
                tests += int(child.attrib.get("tests", 0))
                failures += int(child.attrib.get("failures", 0))
                errors += int(child.attrib.get("errors", 0))
                skipped += int(child.attrib.get("skipped", 0))
    passed = tests - failures - errors - skipped
    if passed < 0:
        passed = 0
    return {
        "tests": tests,
        "passed": passed,
        "failed": failures + errors,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
    }


def _skipped_cases(root: ET.Element) -> list[str]:
    names = []
    for case in root.iter("testcase"):
        skipped = case.find("skipped")
        if skipped is not None:
            reason = skipped.attrib.get("message") or (skipped.text or "").strip() or "skipped"
            names.append(f"{case.attrib.get('classname', '')}::{case.attrib.get('name', '')}: {reason}")
    return names


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", required=True)
    ap.add_argument("--junit", required=True)
    ap.add_argument("--sha", default=os.environ.get("GITHUB_SHA", ""))
    ap.add_argument("--fail-on-skip", action="store_true",
                    help="treat any skipped test as a failed claim (used when CI is supposed to run the suite)")
    ap.add_argument("--notes", default="", help="plain-English notes appended to the job summary")
    a = ap.parse_args(argv)

    path = pathlib.Path(a.junit)
    if not path.exists():
        print(f"missing JUnit file: {path}", file=sys.stderr)
        return 1

    root = ET.parse(path).getroot()
    c = _counts(root)
    sha = a.sha or "(unknown commit)"
    skipped_cases = _skipped_cases(root)

    lines = [
        f"## {a.suite}",
        "",
        f"- Commit: `{sha}`",
        f"- Tests: {c['tests']}",
        f"- Passed: {c['passed']}",
        f"- Failed: {c['failed']}",
        f"- Skipped: {c['skipped']}",
        "",
        "| Suite | Tests | Passed | Failed | Skipped | Commit |",
        "|---|---:|---:|---:|---:|---|",
        f"| {a.suite} | {c['tests']} | {c['passed']} | {c['failed']} | {c['skipped']} | `{sha}` |",
        "",
    ]
    if skipped_cases:
        lines.append("Skipped tests:")
        lines.append("")
        for item in skipped_cases:
            lines.append(f"- `{item}`")
        lines.append("")
    if a.notes:
        lines.append(a.notes.rstrip())
        lines.append("")

    summary = "\n".join(lines)
    print(summary)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(summary)
            if not summary.endswith("\n"):
                f.write("\n")

    if c["tests"] == 0:
        print(f"{a.suite}: no tests were recorded; refusing to claim a result", file=sys.stderr)
        return 1
    if c["failed"]:
        print(f"{a.suite}: {c['failed']} failed", file=sys.stderr)
        return 1
    if a.fail_on_skip and c["skipped"]:
        print(f"{a.suite}: {c['skipped']} skipped; CI is supposed to run this suite in full", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
