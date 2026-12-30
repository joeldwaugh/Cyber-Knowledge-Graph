#!/usr/bin/env python3
"""Write a GitHub job summary from zizmor JSON findings.

  python tools/zizmor_report.py --json test-results/zizmor.json --sha "$GITHUB_SHA"
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from collections import Counter


SEVERITIES = ("informational", "low", "medium", "high")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True)
    ap.add_argument("--sha", default=os.environ.get("GITHUB_SHA", ""))
    a = ap.parse_args(argv)

    path = pathlib.Path(a.json)
    if not path.exists():
        print(f"missing zizmor JSON: {path}", file=sys.stderr)
        return 1
    findings = json.loads(path.read_text())
    if not isinstance(findings, list):
        print("zizmor JSON must be a list of findings", file=sys.stderr)
        return 1

    counts = Counter()
    for finding in findings:
        sev = str((finding.get("determinations") or {}).get("severity") or "unknown").lower()
        counts[sev] += 1

    sha = a.sha or "(unknown commit)"
    lines = [
        "## zizmor",
        "",
        f"- Commit: `{sha}`",
        f"- Findings: {len(findings)}",
        f"- Informational: {counts['informational']}",
        f"- Low: {counts['low']}",
        f"- Medium: {counts['medium']}",
        f"- High: {counts['high']}",
        "",
        "| Suite | Findings | Informational | Low | Medium | High | Commit |",
        "|---|---:|---:|---:|---:|---:|---|",
        (f"| zizmor | {len(findings)} | {counts['informational']} | {counts['low']} | "
         f"{counts['medium']} | {counts['high']} | `{sha}` |"),
        "",
    ]
    if findings:
        lines.append("Findings:")
        lines.append("")
        for finding in findings:
            ident = finding.get("ident", "unknown")
            sev = (finding.get("determinations") or {}).get("severity", "unknown")
            desc = finding.get("desc", "")
            lines.append(f"- `{ident}` ({sev}): {desc}")
        lines.append("")

    summary = "\n".join(lines)
    print(summary)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(summary)
            if not summary.endswith("\n"):
                f.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
