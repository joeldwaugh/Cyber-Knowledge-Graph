"""Download pinned public framework files from their official publishers.

Usage:  python tools/fetch_sources.py [--only SHELF ...] [--cache .cache/sources]
        python tools/fetch_sources.py --check [--only SHELF ...] [--cache .cache/sources]

Writes each file to <cache>/<shelf>/<name>.<ext> and records url, size, sha256 and fetch
time in sources/fetched.lock.json. Public data only: no organization data, no credentials.

--check downloads any missing file, then compares every SHA-256 with sources/fetched.lock.json.
It does not rewrite the lock file. A missing record or a hash mismatch is a failure. CI uses
this so a publisher pin drift cannot silently skip the sources tests.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import urllib.request
from datetime import datetime, timezone

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCK = ROOT / "sources" / "sources.lock.yaml"
FETCHED = ROOT / "sources" / "fetched.lock.json"


def ext_for(url: str) -> str:
    u = url.split("?")[0]
    if "/tar.gz/" in u:
        return ".tar.gz"
    for e in (".json", ".yaml", ".yml"):
        if u.endswith(e):
            return e
    return ".json"


def fetch(url: str, dest: pathlib.Path) -> tuple[str, int]:
    req = urllib.request.Request(url, headers={"User-Agent": "atlas-kg-fetch/1.0"})
    h = hashlib.sha256()
    n = 0
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(req, timeout=300) as r, open(tmp, "wb") as f:
        while chunk := r.read(1 << 20):
            h.update(chunk)
            f.write(chunk)
            n += len(chunk)
    tmp.replace(dest)
    return h.hexdigest(), n


def sha256_file(path: pathlib.Path) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--cache", default=str(ROOT / ".cache" / "sources"))
    ap.add_argument("--check", action="store_true",
                    help="verify downloads against sources/fetched.lock.json; do not rewrite the lock")
    a = ap.parse_args(argv)
    lock = yaml.safe_load(LOCK.read_text())["shelves"]
    fetched = json.loads(FETCHED.read_text()) if FETCHED.exists() else {}
    if a.check and not fetched:
        print("sources/fetched.lock.json is missing; cannot verify downloads", file=sys.stderr)
        return 1
    drift = []
    for shelf, spec in lock.items():
        if a.only and shelf not in a.only:
            continue
        d = pathlib.Path(a.cache) / shelf
        d.mkdir(parents=True, exist_ok=True)
        for name, url in spec["files"].items():
            dest = d / f"{name}{ext_for(url)}"
            prev = fetched.get(shelf, {}).get(name, {}).get("sha256")
            if a.check:
                if dest.exists():
                    sha, n = sha256_file(dest)
                    if prev and sha == prev:
                        print(f"{shelf:28s} {name:12s} {n:>11,d} B  {sha[:16]}  cached")
                        continue
                sha, n = fetch(url, dest)
                if not prev:
                    drift.append(f"{shelf}/{name}: no SHA-256 recorded in sources/fetched.lock.json")
                elif sha != prev:
                    drift.append(f"{shelf}/{name}: sha256 {sha[:12]} != locked {prev[:12]}")
                print(f"{shelf:28s} {name:12s} {n:>11,d} B  {sha[:16]}")
                continue
            sha, n = fetch(url, dest)
            if prev and prev != sha:
                print(f"WARNING {shelf}/{name}: sha256 changed {prev[:12]} -> {sha[:12]} (review before loading)",
                      file=sys.stderr)
            fetched.setdefault(shelf, {})[name] = {
                "url": url, "bytes": n, "sha256": sha,
                "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            print(f"{shelf:28s} {name:12s} {n:>11,d} B  {sha[:16]}")
    if a.check:
        if drift:
            print("pin drift or missing lock records:", *drift, sep="\n  ", file=sys.stderr)
            return 1
        print("all downloaded files match sources/fetched.lock.json")
        return 0
    FETCHED.write_text(json.dumps(fetched, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
