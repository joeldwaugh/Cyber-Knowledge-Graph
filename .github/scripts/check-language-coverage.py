#!/usr/bin/env python3
"""Fail when a detected language or package manifest has no coverage-map entry."""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - CI installs PyYAML
    yaml = None


SCANNER_HINTS = {
    "Rust": "add CodeQL rust or Semgrep rust rules, plus OSV-Scanner/Trivy for Cargo.toml and Cargo.lock",
    "Go": "add CodeQL go, plus OSV-Scanner for go.mod",
    "JavaScript": "add CodeQL javascript-typescript, plus OSV-Scanner for package.json",
    "TypeScript": "add CodeQL javascript-typescript, plus OSV-Scanner for package.json",
    "Java": "add CodeQL java-kotlin, plus OSV-Scanner for pom.xml or Gradle lockfiles",
    "Ruby": "add CodeQL ruby, plus OSV-Scanner for Gemfile.lock",
    "HCL": "add Trivy config and Semgrep terraform rules for Terraform/HCL",
    "Terraform": "add Trivy config and Semgrep terraform rules for Terraform/HCL",
    "Shell": "record Shell in the coverage map; this repo's shell is limited to CI and local helper scripts",
}


def load_map(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    if yaml is not None:
        return yaml.safe_load(text)
    raise SystemExit("PyYAML is required to read security/language-coverage.yml")


def ignored(path: Path, root: Path, ignore_paths: list[str]) -> bool:
    rel = str(path.relative_to(root)).replace("\\", "/")
    return any(rel == item.rstrip("/") or rel.startswith(item) for item in ignore_paths)


def detect(root: Path, coverage: dict) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    detect_cfg = coverage.get("detect") or {}
    ignore = coverage.get("ignore_paths") or []
    extensions = detect_cfg.get("extensions") or {}
    filenames = detect_cfg.get("filenames") or {}
    directories = detect_cfg.get("directories") or {}

    for rel, language in directories.items():
        if (root / rel).exists():
            found.setdefault(language, set()).add(rel)

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if ignored(path, root, ignore):
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        if path.name in filenames:
            found.setdefault(filenames[path.name], set()).add(rel)
            found.setdefault(f"manifest:{path.name}", set()).add(rel)
        language = extensions.get(path.suffix.lower())
        if language:
            found.setdefault(language, set()).add(rel)
    return found


def language_files(root: Path, coverage: dict, language: str) -> list[Path]:
    detect_cfg = coverage.get("detect") or {}
    extensions = detect_cfg.get("extensions") or {}
    filenames = detect_cfg.get("filenames") or {}
    matches = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if ".git" in path.relative_to(root).parts:
            continue
        if filenames.get(path.name) == language or extensions.get(path.suffix.lower()) == language:
            matches.append(path)
    return matches


def drop_fixture_only_linguist(root: Path, coverage: dict, linguist: list[str]) -> list[str]:
    """Drop a linguist language when every matching file is under an ignored path."""
    ignore = coverage.get("ignore_paths") or []
    kept = []
    for name in linguist:
        matches = language_files(root, coverage, name)
        if matches and all(ignored(path, root, ignore) for path in matches):
            continue
        kept.append(name)
    return kept


def linguist_languages(repo: str, token: str) -> list[str]:
    if not repo or not token:
        return []
    url = f"https://api.github.com/repos/{repo}/languages"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.netloc != "api.github.com":
        return []
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "atlas-kg-language-coverage",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.loads(resp.read())
            return sorted(payload)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"linguist API unavailable: {exc}")
        return []


def missing_entries(found: dict[str, set[str]], coverage: dict, linguist: list[str]) -> list[dict]:
    languages = coverage.get("languages") or {}
    manifests = coverage.get("manifests") or {}
    missing = []
    names = set(found) | set(linguist)
    for name in sorted(names):
        if name.startswith("manifest:"):
            manifest = name.split(":", 1)[1]
            if manifest not in manifests:
                missing.append(
                    {
                        "kind": "manifest",
                        "name": manifest,
                        "paths": sorted(found.get(name) or []),
                        "hint": SCANNER_HINTS.get(
                            (coverage.get("detect") or {}).get("filenames", {}).get(manifest, ""),
                            f"add dependency scanners for {manifest}",
                        ),
                    }
                )
            continue
        if name not in languages:
            missing.append(
                {
                    "kind": "language",
                    "name": name,
                    "paths": sorted(found.get(name) or []),
                    "hint": SCANNER_HINTS.get(name, f"add scanners for {name} and record them in security/language-coverage.yml"),
                }
            )
    return missing


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--map", default="security/language-coverage.yml")
    parser.add_argument("--json-out", default="")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    coverage = load_map(Path(args.map) if Path(args.map).is_absolute() else root / args.map)
    found = detect(root, coverage)
    raw_linguist = linguist_languages(
        os.environ.get("GITHUB_REPOSITORY", ""),
        os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "",
    )
    linguist = drop_fixture_only_linguist(root, coverage, raw_linguist)
    ignored_linguist = [name for name in raw_linguist if name not in linguist]
    missing = missing_entries(found, coverage, linguist)
    payload = {
        "detected": {key: sorted(value) for key, value in sorted(found.items())},
        "linguist": linguist,
        "ignored_linguist": ignored_linguist,
        "missing": missing,
        "outcome": "fail" if missing else "pass",
    }
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload, indent=2))
    if missing:
        print("Language coverage check failed. Add scanners, then record them in security/language-coverage.yml:")
        for row in missing:
            print(f"  {row['kind']} {row['name']}: {row['hint']}")
            for path in row["paths"][:8]:
                print(f"    {path}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
