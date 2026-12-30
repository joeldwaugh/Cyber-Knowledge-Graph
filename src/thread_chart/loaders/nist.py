"""NIST SP 800-53 Rev. 5 (release 5.2.0) from the official OSCAL 1.2.3 catalog and baseline
profiles in usnistgov/oscal-content (pinned commit).

Vertices: NistControl (controls and enhancements, key = OSCAL id, e.g. ac-2, ac-2.1),
NistParameter, NistAssessmentObjective (SP 800-53A objectives carried in the catalog),
NistBaseline (LOW / MODERATE / HIGH / PRIVACY).
Edges: enhancement_of, has_parameter, has_objective, includes_control.
"""
from __future__ import annotations

import re

from .base import Builder, LoadResult, shelf_meta, source

PARAM = re.compile(r"\{\{\s*insert:\s*param,\s*([^}\s]+)\s*\}\}")


def _prop(obj, name, cls=None):
    for p in obj.get("props") or []:
        if p["name"] == name and (cls is None or p.get("class") == cls):
            return p["value"]
    return None


def _label(obj):
    for p in obj.get("props") or []:
        if p["name"] == "label" and not p.get("class"):
            return p["value"]
    return _prop(obj, "label")


def _prose(part, depth=0) -> str:
    out = []
    if part.get("prose"):
        lbl = _prop(part, "label")
        out.append(((lbl + " ") if lbl else "") + PARAM.sub(r"[\1]", part["prose"]))
    for p in part.get("parts") or []:
        if p.get("name") in ("item", "statement") or depth == 0:
            out.append(_prose(p, depth + 1))
    return " ".join(x for x in out if x)


def build(src) -> tuple[list[dict], dict]:
    cat = src.json("catalog")["catalog"]
    b = Builder.for_shelf(src, "catalog")
    n_obj = 0

    def objectives(owner_id: str, part: dict):
        nonlocal n_obj
        for p in part.get("parts") or []:
            if p.get("name") != "assessment-objective":
                continue
            oid = b.v("NistAssessmentObjective", p["id"], name=_prop(p, "label") or p["id"], summary=p.get("prose"))
            b.e("has_objective", owner_id, oid, "NistAssessmentObjective")
            n_obj += 1
            objectives(oid, p)

    def control(c: dict, family: str, parent: str | None):
        withdrawn = _prop(c, "status") == "withdrawn"
        stmt = next((p for p in c.get("parts") or [] if p["name"] == "statement"), None)
        summary = ("[Withdrawn] " if withdrawn else "") + (_prose(stmt) if stmt else "")
        cid = b.v("NistControl", c["id"], name=f"{_label(c) or c['id'].upper()} {c.get('title', '')}".strip(),
                  summary=summary or None, family=family, control_class=c.get("class"), sort_id=_prop(c, "sort-id"),
                  is_sub=parent is not None)
        if parent:
            b.e("enhancement_of", cid, parent, "NistControl")
        for prm in c.get("params") or []:
            pid = b.v("NistParameter", prm["id"], name=prm.get("label") or prm["id"],
                      summary=(prm.get("guidelines") or [{}])[0].get("prose") if prm.get("guidelines") else None)
            b.e("has_parameter", cid, pid, "NistParameter")
        for p in c.get("parts") or []:
            if p["name"] == "assessment-objective":
                objectives(cid, {"parts": [p]})
        for sub in c.get("controls") or []:
            control(sub, family, cid)

    for g in cat["groups"]:
        for c in g.get("controls") or []:
            control(c, g["id"], None)
    base_counts = {}
    for level in ("low", "moderate", "high", "privacy"):
        prof = src.json(level)["profile"]
        bid = b.v("NistBaseline", f"baseline:{level}", name=prof["metadata"]["title"], baseline_level=level.upper())
        ids = [i for imp in prof["imports"] for inc in imp.get("include-controls") or [] for i in inc.get("with-ids") or []]
        for i in ids:
            b.e("includes_control", bid, b.vid(i), "NistControl")
        base_counts[level] = len(ids)
    md = cat["metadata"]
    return b.docs(), {"version": md.get("version"), "oscal_version": md.get("oscal-version"), "objectives": n_obj,
                      "baselines": base_counts}


def load(shelf: str = "nist80053@5.2.0") -> LoadResult:
    src = source(shelf)
    docs, info = build(src)
    if info["version"] != shelf.split("@")[1]:
        raise ValueError(f"catalog says {info['version']}, shelf is {shelf}")
    if f"oscal@{info['oscal_version']}" != src.meta.get("source_format"):
        raise ValueError(f"catalog is OSCAL {info['oscal_version']}, lock expects {src.meta.get('source_format')}")
    return LoadResult({shelf: docs}, info, {shelf: shelf_meta(src, "catalog")})
