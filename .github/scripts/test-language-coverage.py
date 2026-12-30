#!/usr/bin/env python3
"""Prove the language coverage guard trips on a Cargo.toml / .rs fixture."""
from __future__ import annotations

import importlib.util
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


def load_check():
    spec = importlib.util.spec_from_file_location("check_language_coverage", CHECK)
    if spec is None or spec.loader is None:
        raise SystemExit("unable to load check-language-coverage.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def assert_fixture_only_linguist_is_ignored() -> None:
    check = load_check()
    coverage = check.load_map(MAP)
    found = check.detect(ROOT, coverage)
    linguist = check.drop_fixture_only_linguist(ROOT, coverage, ["Python", "Rust"])
    if "Rust" in linguist:
        raise SystemExit("linguist Rust from the ignored fixture should be dropped")
    if "Python" not in linguist:
        raise SystemExit("linguist Python with production files should be kept")
    missing = check.missing_entries(found, coverage, linguist)
    if missing:
        raise SystemExit(f"fixture-only linguist Rust should not fail the guard: {missing}")
    raw = ["Python", "Rust"]
    ignored = [name for name in raw if name not in linguist]
    if ignored != ["Rust"]:
        raise SystemExit(f"fixture-only linguist Rust should be recorded as ignored: {ignored}")

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "src").mkdir()
        (work / "src" / "lib.rs").write_text("pub fn fixture() {}\n", encoding="utf-8")
        kept = check.drop_fixture_only_linguist(work, coverage, ["Rust"])
        if kept != ["Rust"]:
            raise SystemExit("linguist Rust should stay when a matching file is outside ignored paths")


def main() -> int:
    assert_fixture_only_linguist_is_ignored()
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
