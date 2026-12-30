#!/usr/bin/env python3
"""Prove the language coverage guard trips on a Cargo.toml / .rs fixture."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / ".github/scripts/check-language-coverage.py"
MAP = ROOT / "security/language-coverage.yml"
FIXTURE = ROOT / "security/fixtures/language-coverage/uncovered-rust"


def run(root: Path, json_out: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            str(CHECK),
            "--root",
            str(root),
            "--map",
            str(MAP),
            "--json-out",
            str(json_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def main() -> int:
    with tempfile.TemporaryDirectory() as report_dir:
        current = run(ROOT, Path(report_dir) / "current.json")
        if current.returncode != 0:
            print(current.stdout)
            print(current.stderr)
            raise SystemExit("current repository should pass the language coverage guard")

        if not (FIXTURE / "Cargo.toml").is_file() or not (FIXTURE / "src" / "lib.rs").is_file():
            raise SystemExit("missing uncovered-rust fixture")

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "src").mkdir()
            (work / "Cargo.toml").write_text((FIXTURE / "Cargo.toml").read_text(encoding="utf-8"), encoding="utf-8")
            (work / "src" / "lib.rs").write_text((FIXTURE / "src" / "lib.rs").read_text(encoding="utf-8"), encoding="utf-8")
            report = Path(report_dir) / "rust.json"
            tripped = run(work, report)
            print(tripped.stdout)
            if tripped.returncode == 0:
                raise SystemExit("Cargo.toml / .rs fixture should fail the language coverage guard")
            payload = json.loads(report.read_text(encoding="utf-8"))
            names = {row["name"] for row in payload.get("missing") or []}
            if "Rust" not in names and "Cargo.toml" not in names:
                raise SystemExit(f"guard failed but did not name Rust or Cargo.toml: {names}")
            if "CodeQL" not in tripped.stdout and "Cargo.toml" not in tripped.stdout:
                raise SystemExit("guard message should say which scanners to add")
    print("language coverage fixture test passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
