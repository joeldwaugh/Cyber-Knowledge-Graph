#!/usr/bin/env python3
"""Write the combined security-scan job summary from per-tool counts files."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

ARTIFACTS = {
    "CodeQL": "codeql-results",
    "Semgrep": "semgrep-results",
    "Bandit": "bandit-results",
    "OSV-Scanner": "osv-scanner-results",
    "pip-audit": "pip-audit-results",
    "dependency-review": "dependency-review-results",
    "gitleaks": "gitleaks-results",
    "gitleaks-history": "gitleaks-history-results",
    "Trivy": "trivy-results",
    "Scorecard": "scorecard-results",
}


def load_counts(path: Path) -> dict | None:
    counts = path / "counts.json"
    if not counts.exists():
        return None
    return json.loads(counts.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-url", default="")
    parser.add_argument("--artifacts-dir", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--job-result", action="append", nargs=2, metavar=("NAME", "RESULT"))
    args = parser.parse_args()

    artifacts = Path(args.artifacts_dir)
    rows = []
    missing = []
    failed = []
    skipped_ok = {"skipped"}
    for name, result in args.job_result or []:
        directory = ARTIFACTS.get(name, "")
        payload = load_counts(artifacts / directory) if directory else None
        if result in skipped_ok:
            rows.append((name, "skipped", "-", "-", "-", "-", "-"))
            continue
        if payload is None:
            missing.append(name)
            rows.append((name, result or "missing", "-", "-", "-", "-", "-"))
            if result != "success":
                failed.append(f"{name} ({result})")
            continue
        outcome = payload.get("outcome", "fail")
        findings = payload.get("findings") or {}
        if outcome != "pass" or result != "success":
            failed.append(name)
        rows.append(
            (
                name,
                outcome if result == "success" else result,
                findings.get("critical", payload.get("blocking", "-")),
                findings.get("high", "-"),
                findings.get("medium", "-"),
                findings.get("low", "-"),
                payload.get("total", "-"),
            )
        )

    overall = "fail" if missing or failed else "pass"
    lines = [
        "# Security scan results",
        "",
        f"- Commit: `{args.commit}`",
        f"- Outcome: **{overall}**",
    ]
    if args.run_url:
        lines.append(f"- Run: {args.run_url}")
    lines.extend(
        [
            "",
            "Published finding counts must cite this run URL. These numbers come from this run.",
            "The gate fails only on new high or critical findings and on secrets. Other findings are advisory.",
            "",
            "| Tool | Outcome | Critical | High | Medium | Low | Total |",
            "|---|---|---:|---:|---:|---:|---:|",
        ]
    )
    for row in rows:
        lines.append("| " + " | ".join(str(c) for c in row) + " |")
    lines.append("")
    if missing:
        lines.append("Missing artifacts: " + ", ".join(missing))
        lines.append("")
    if failed:
        lines.append("Failed jobs: " + ", ".join(failed))
        lines.append("")

    text = "\n".join(lines) + "\n"
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text, end="")
    combined = {"commit": args.commit, "outcome": overall, "run_url": args.run_url, "jobs": rows}
    Path(args.out).with_suffix(".json").write_text(json.dumps(combined, indent=2) + "\n", encoding="utf-8")
    return 0 if overall == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
