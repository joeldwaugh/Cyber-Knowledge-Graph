"""MITRE ATT&CK (Enterprise, ICS, Mobile) from the official STIX 2.1 bundles (attack-stix-data).

Vertices: tactics, techniques (incl. sub-techniques), mitigations, detection strategies,
analytics, data components (with log sources), ICS assets.
Edges: in_tactic, subtechnique_of, mitigates, detects, has_analytic, uses_component, targets_asset.
Revoked objects are skipped; deprecated ones are kept with deprecated = true and no tactic edges.
Groups, software and campaigns are out of scope for Phase 1 (DESIGN 3.2).
"""
from __future__ import annotations

from collections import Counter

from .base import Builder, LoadResult, result_for, KeyCollision, Source, source

DOMAINS = {"attack-ent": "enterprise", "attack-ics": "ics", "attack-mob": "mobile"}


def _ext(o: dict) -> str | None:
    for r in o.get("external_references") or []:
        if r.get("source_name") in ("mitre-attack", "mitre-ics-attack", "mitre-mobile-attack") and r.get("external_id"):
            return r["external_id"]
    return None


def build(src: Source) -> tuple[list[dict], dict]:
    ns = src.shelf.split("@")[0]
    dom = DOMAINS[ns]
    b = Builder.for_shelf(src, "bundle")
    objs = src.json("bundle")["objects"]
    by_stix: dict[str, tuple[str, str]] = {}   # stix id -> (vertex id, label)
    skipped = Counter()
    tactic_by_short: dict[str, str] = {}

    def live(o):
        if o.get("revoked"):
            skipped["revoked"] += 1
            return False
        return True

    for o in objs:
        t = o["type"]
        if t not in ("x-mitre-tactic", "attack-pattern", "course-of-action", "x-mitre-detection-strategy",
                     "x-mitre-analytic", "x-mitre-data-component", "x-mitre-asset") or not live(o):
            continue
        key = _ext(o)
        if not key:
            skipped[f"no_external_id:{t}"] += 1
            continue
        dep = bool(o.get("x_mitre_deprecated"))
        if t == "course-of-action" and not key.startswith("M"):
            skipped["legacy_mitigation_with_technique_id"] += 1   # pre-2018 deprecated objects
            continue
        common = dict(name=o.get("name"), summary=o.get("description"), domain=dom, stix_id=o["id"])
        if t == "x-mitre-tactic":
            i = b.v("AttackTactic", key, **common)
            tactic_by_short[o["x_mitre_shortname"]] = i
            lbl = "AttackTactic"
        elif t == "attack-pattern":
            i = b.v("AttackTechnique", key, is_sub=bool(o.get("x_mitre_is_subtechnique")),
                    platforms=o.get("x_mitre_platforms"), deprecated=dep, **common)
            lbl = "AttackTechnique"
        elif t == "course-of-action":
            i = b.v("AttackMitigation", key, deprecated=dep, **common)
            lbl = "AttackMitigation"
        elif t == "x-mitre-detection-strategy":
            if dep:
                skipped["deprecated:detection-strategy"] += 1
                continue
            i = b.v("AttackDetectionStrategy", key, **common)
            lbl = "AttackDetectionStrategy"
        elif t == "x-mitre-analytic":
            if dep:
                skipped["deprecated:analytic"] += 1
                continue
            i = b.v("AttackAnalytic", key, platforms=o.get("x_mitre_platforms"), **common)
            lbl = "AttackAnalytic"
        elif t == "x-mitre-data-component":
            if dep:
                skipped["deprecated:data-component"] += 1
                continue
            ls = [f"{x.get('name')}:{x.get('channel')}" for x in o.get("x_mitre_log_sources") or []]
            i = b.v("AttackDataComponent", key, log_sources=ls, **common)
            lbl = "AttackDataComponent"
        else:
            i = b.v("AttackAsset", key, platforms=o.get("x_mitre_platforms"), **common)
            lbl = "AttackAsset"
        by_stix[o["id"]] = (i, lbl)

    for o in objs:   # tactic membership, analytics of detection strategies, log-source references
        if o["id"] not in by_stix:
            continue
        i, lbl = by_stix[o["id"]]
        if lbl == "AttackTechnique" and not o.get("x_mitre_deprecated"):
            for k in o.get("kill_chain_phases") or []:
                tac = tactic_by_short.get(k.get("phase_name"))
                if tac:
                    b.e("in_tactic", i, tac, "AttackTactic")
        elif lbl == "AttackDetectionStrategy":
            for ref in o.get("x_mitre_analytic_refs") or []:
                if ref in by_stix:
                    b.e("has_analytic", i, by_stix[ref][0], "AttackAnalytic")
        elif lbl == "AttackAnalytic":
            seen = set()
            for ref in o.get("x_mitre_log_source_references") or []:
                dc = by_stix.get(ref.get("x_mitre_data_component_ref"))
                if dc and dc[0] not in seen:
                    seen.add(dc[0])
                    b.e("uses_component", i, dc[0], "AttackDataComponent",
                        log_source=f"{ref.get('name')}:{ref.get('channel')}")

    rel_map = {"subtechnique-of": ("subtechnique_of", "AttackTechnique", "AttackTechnique"),
               "mitigates": ("mitigates", "AttackMitigation", "AttackTechnique"),
               "detects": ("detects", "AttackDetectionStrategy", "AttackTechnique"),
               "targets": ("targets_asset", "AttackTechnique", "AttackAsset")}
    for o in objs:
        if o["type"] != "relationship" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        m = rel_map.get(o["relationship_type"])
        if not m:
            continue
        s, d = by_stix.get(o["source_ref"]), by_stix.get(o["target_ref"])
        if not s or not d or s[1] != m[1] or d[1] != m[2]:
            skipped[f"rel_unresolved:{o['relationship_type']}"] += 1
            continue
        b.e(m[0], s[0], d[0], m[2])

    docs = b.docs()
    return docs, {"skipped": dict(skipped)}


def load(shelf: str) -> LoadResult:
    src = source(shelf)
    docs, info = build(src)
    return result_for(src, docs, info, "bundle")
