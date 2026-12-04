"""MITRE ATLAS from the official atlas-data release file (dist/v6/ATLAS-<version>.yaml, format 6.x).

Vertices: tactics, techniques (incl. sub-techniques), mitigations, case studies.
Edges: achieves -> in_tactic, specializes -> subtechnique_of, mitigates, employs (case study -> technique).
Entities, software and the ATLAS -> ATT&CK references are not loaded in Phase 1 (open item OI-07).
"""
from __future__ import annotations

import re
from collections import Counter

from .base import Builder, LoadResult, result_for, Source, source

KIND = {"tactic": "AtlasTactic", "technique": "AtlasTechnique", "mitigation": "AtlasMitigation",
        "case-study": "AtlasCaseStudy"}
REL = {"achieves": ("in_tactic", "AtlasTechnique", "AtlasTactic"),
       "specializes": ("subtechnique_of", "AtlasTechnique", "AtlasTechnique"),
       "mitigates": ("mitigates", "AtlasMitigation", "AtlasTechnique"),
       "employs": ("employs", "AtlasCaseStudy", "AtlasTechnique")}


def build(src: Source) -> tuple[list[dict], dict]:
    d = src.yaml("data")
    if not str(d.get("format-version", "")).startswith("6."):
        raise ValueError(f"unsupported ATLAS data format {d.get('format-version')}")
    b = Builder.for_shelf(src, "data")
    labels: dict[str, str] = {}
    for section in ("tactics", "techniques", "mitigations", "case-studies"):
        for key, o in (d.get(section) or {}).items():
            lbl = KIND[o["object-type"]]
            extra = {}
            if lbl == "AtlasTechnique":
                extra = dict(is_sub=bool(re.match(r"^AML\.T\d{4}\.\d{3}$", key)), maturity=o.get("maturity"),
                             platforms=o.get("platforms"))
            b.v(lbl, key, name=o.get("name"), summary=o.get("description"), **extra)
            labels[key] = lbl
    skipped = Counter()
    for _src, by_type in (d.get("relationships") or {}).items():
        for rtype, rels in (by_type or {}).items():
            m = REL.get(rtype)
            if not m:
                skipped[f"type:{rtype}"] += len(rels or [])
                continue
            for r in rels or []:
                s, t = r.get("source"), r.get("target")
                if labels.get(s) != m[1] or labels.get(t) != m[2]:
                    skipped[f"unresolved:{rtype}"] += 1
                    continue
                props = {}
                if rtype == "employs" and r.get("step-id"):
                    props["position"] = int(re.sub(r"\D", "", r["step-id"]) or 0)
                b.e(m[0], b.vid(s), b.vid(t), m[2], **props)
    return b.docs(), {"skipped": dict(skipped), "format": d.get("format-version")}


def load(shelf: str) -> LoadResult:
    src = source(shelf)
    docs, info = build(src)
    return result_for(src, docs, info, "data")
