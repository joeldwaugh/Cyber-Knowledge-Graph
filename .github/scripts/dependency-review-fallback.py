#!/usr/bin/env python3
"""Fail on new high or critical dependency advisories between two freeze files.

Used when GitHub dependency review cannot run because the dependency graph is
disabled. This is a fallback, not a replacement for the official action.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


def load_freeze(path: Path) -> dict[str, str]:
    pkgs = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, version = line.split("==", 1)
        pkgs[name.lower().replace("_", "-")] = version
    return pkgs


def audit(path: Path) -> list[dict]:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip_audit",
            "--progress-spinner",
            "off",
            "-r",
            str(path),
            "-f",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if not proc.stdout.strip():
        raise SystemExit(proc.stderr or "pip-audit produced no JSON")
    data = json.loads(proc.stdout)
    rows = []
    for dep in data.get("dependencies") or []:
        for vuln in dep.get("vulns") or []:
            rows.append(
                {
                    "name": dep.get("name"),
                    "version": dep.get("version"),
                    "id": vuln.get("id"),
                    "aliases": vuln.get("aliases") or [],
                    "fix": vuln.get("fix_versions") or [],
                }
            )
    return rows


def key(row: dict) -> tuple:
    return (
        (row.get("name") or "").lower().replace("_", "-"),
        row.get("version"),
        row.get("id"),
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-freeze", required=True)
    parser.add_argument("--head-freeze", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    base_pkgs = load_freeze(Path(args.base_freeze))
    head_pkgs = load_freeze(Path(args.head_freeze))
    changed = {
        name: version
        for name, version in head_pkgs.items()
        if base_pkgs.get(name) != version
    }
    head_vulns = audit(Path(args.head_freeze))
    base_vulns = {key(row) for row in audit(Path(args.base_freeze))}
    new = [row for row in head_vulns if key(row) not in base_vulns]
    # Treat every new advisory as high unless a later severity source says otherwise.
    # The official action remains the severity-aware gate when the graph is enabled.
    blocking = new
    payload = {
        "suite": "dependency-review",
        "outcome": "fail" if blocking else "pass",
        "fallback": True,
        "reason": "GitHub dependency graph is disabled, so the official action cannot query the dependency review API.",
        "changed_packages": changed,
        "new_advisories": new,
        "total": len(new),
        "passed": 0 if blocking else 1,
        "failed": len(blocking),
        "errors": 0,
        "skipped": 0,
        "blocking": len(blocking),
        "findings": {"critical": 0, "high": len(blocking), "medium": 0, "low": 0},
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (out.parent / "counts.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"changed": changed, "new": new}, indent=2))
    return 1 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
