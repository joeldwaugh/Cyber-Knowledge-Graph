"""Neutral export (DESIGN 2.11 exit path): every document of a container as JSON Lines, system
fields removed, plus a manifest with counts and SHA-256 per file. The format is plain
vertex/edge JSON, so it loads into any graph or document store, and into Cosmos again.

Run inside the organisation for estate; the snapshot lands in the immutable storage container.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
from collections import Counter

from .ids import now_iso, strip_system


def export_container(container, out_dir: str | pathlib.Path, name: str, *, partition_key: str | None = None) -> dict:
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    p = out / f"{name}.jsonl"
    n = Counter()
    h = hashlib.sha256()
    q = "SELECT * FROM c"
    it = container.query_items(q, partition_key=partition_key) if partition_key else \
        container.query_items(q, enable_cross_partition_query=True)
    with p.open("w", encoding="utf-8") as f:
        for d in it:
            line = json.dumps(strip_system(d), ensure_ascii=False, sort_keys=True) + "\n"
            f.write(line)
            h.update(line.encode())
            n[d.get("doc_type", "?")] += 1
    return {"file": p.name, "sha256": h.hexdigest(), "counts": dict(n)}


def export_all(containers: dict, out_dir: str | pathlib.Path) -> dict:
    files = [export_container(c, out_dir, name) for name, c in containers.items() if c is not None]
    manifest = {"exported_at": now_iso(), "format": "atlas-jsonl/1", "files": files}
    (pathlib.Path(out_dir) / "manifest.json").write_text(json.dumps(manifest, indent=1))
    return manifest
