"""MITRE D3FEND 1.6.0 from the official JSON-LD ontology and the published full mappings file.

T0 shelf d3fend@1.6.0:
  D3Tactic (direct subclasses of DefensiveTactic), D3Technique (descendants of DefensiveTechnique,
  keyed by d3fend-id, e.g. D3-NTA), D3Artifact (descendants of Artifact, keyed by local name).
  Edges: subclass_of, in_tactic (d3f:enables), acts_on (technique -> artifact, props.verb = the
  D3FEND property, e.g. analyzes / hardens / isolates). [Deviation from the publisher model: one acts_on label with a
  verb instead of one label per verb.]
T1 crosswalk xw:d3fend-attack@1.6.0 (authority publisher): counters (D3Technique -> ATT&CK
  technique) from d3fend-full-mappings.json, Enterprise and ICS only (SPARTA rows are skipped).
  ATT&CK ids are pinned to v20.0. Ids D3FEND still uses that ATT&CK has revoked are followed
  along revoked-by to the live replacement (props.rationale records it); ids with no live
  replacement are skipped and counted.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from .base import Builder, LoadResult, shelf_meta, source

XW = "xw:d3fend-attack@1.6.0"
ATTACK_PIN = {"ATTACKEnterpriseTechnique": "attack-ent@v20.0", "ATTACKICSTechnique": "attack-ics@v20.0"}


def _ids(v) -> list[str]:
    if v is None:
        return []
    vs = v if isinstance(v, list) else [v]
    return [x["@id"] for x in vs if isinstance(x, dict) and "@id" in x]


def _local(iri: str) -> str:
    return iri.split("#")[-1].split(":", 1)[-1]


def _attack_index(shelf_pk: str) -> tuple[set[str], dict[str, str]]:
    """Live technique ids in the pinned ATT&CK shelf, and revoked id -> replacement id (revoked-by)."""
    objs = source(shelf_pk).json("bundle")["objects"]
    ext = {}
    for o in objs:
        if o["type"] == "attack-pattern":
            for r in o.get("external_references") or []:
                if r.get("external_id", "").startswith("T"):
                    ext[o["id"]] = (r["external_id"], bool(o.get("revoked")))
    live = {e for e, rev in ext.values() if not rev}
    repl = {}
    for o in objs:
        if o["type"] == "relationship" and o["relationship_type"] == "revoked-by" and o["source_ref"] in ext \
                and o["target_ref"] in ext:
            repl[ext[o["source_ref"]][0]] = ext[o["target_ref"]][0]
    return live, repl


def load(shelf: str = "d3fend@1.6.0") -> LoadResult:
    src = source(shelf)
    g = src.json("ontology")["@graph"]
    byid = {n["@id"]: n for n in g}
    parents = {i: [p for p in _ids(n.get("rdfs:subClassOf")) if not p.startswith("_:")] for i, n in byid.items()}
    restr = {i: _ids(n.get("rdfs:subClassOf")) for i, n in byid.items()}

    def descends(i: str, root: str, seen=None) -> bool:
        seen = seen or set()
        for p in parents.get(i, []):
            if p == root or (p not in seen and (seen.add(p) or descends(p, root, seen))):
                return True
        return False

    b = Builder.for_shelf(src, "ontology")
    kind: dict[str, tuple[str, str]] = {}   # iri -> (label, vertex id)
    for i, n in byid.items():
        if i.startswith("_:") or "rdfs:label" not in n:
            continue
        if "d3f:DefensiveTactic" in parents.get(i, []):
            kind[i] = ("D3Tactic", b.v("D3Tactic", _local(i), name=n["rdfs:label"], summary=n.get("d3f:definition")))
        elif n.get("d3f:d3fend-id") and descends(i, "d3f:DefensiveTechnique"):
            kind[i] = ("D3Technique", b.v("D3Technique", n["d3f:d3fend-id"], name=n["rdfs:label"],
                                          summary=n.get("d3f:definition")))
        elif descends(i, "d3f:Artifact"):
            kind[i] = ("D3Artifact", b.v("D3Artifact", _local(i), name=n["rdfs:label"], summary=n.get("d3f:definition")))
    verbs = Counter()
    for i, (lbl, vid) in kind.items():
        n = byid[i]
        for p in parents.get(i, []):
            if p in kind and kind[p][0] == lbl and lbl != "D3Tactic":
                b.e("subclass_of", vid, kind[p][1], lbl)
        if lbl != "D3Technique":
            continue
        for t in _ids(n.get("d3f:enables")):
            if t in kind and kind[t][0] == "D3Tactic":
                b.e("in_tactic", vid, kind[t][1], "D3Tactic")
        rels: list[tuple[str, str]] = []
        for prop, val in n.items():               # direct property assertions
            if prop.startswith("d3f:") and prop not in ("d3f:enables", "d3f:d3fend-id", "d3f:definition"):
                rels += [(_local(prop), t) for t in _ids(val)]
        for r in restr.get(i, []):                # owl:Restriction someValuesFrom
            rn = byid.get(r) or {}
            if rn.get("@type") == "owl:Restriction":
                prop = (rn.get("owl:onProperty") or {}).get("@id")
                for t in _ids(rn.get("owl:someValuesFrom")):
                    if prop == "d3f:enables" and t in kind and kind[t][0] == "D3Tactic":
                        b.e("in_tactic", vid, kind[t][1], "D3Tactic")
                    elif prop:
                        rels.append((_local(prop), t))
        for verb, t in rels:
            if t in kind and kind[t][0] == "D3Artifact":
                b.e("acts_on", vid, kind[t][1], "D3Artifact", verb=verb)
                verbs[verb] += 1
    docs = b.docs()

    # ---- crosswalk: counters (D3 technique -> ATT&CK technique)
    xw = Builder("d3fend-attack", "1.6.0", XW, tier="T1", authority="publisher",
                 source_uri=src.urls["mappings"], source_sha256=src.sha["mappings"])
    d3_by_iri = {byid[i]["@id"]: vid for i, (lbl, vid) in kind.items() if lbl == "D3Technique"}
    grounds: dict[tuple[str, str, str], set] = defaultdict(set)
    skipped = Counter()
    for row in src.json("mappings")["results"]["bindings"]:
        root = row["framework_root_iri"]["value"].split("#")[-1]
        shelf_pk = ATTACK_PIN.get(root)
        if not shelf_pk:
            skipped[f"framework:{root}"] += 1
            continue
        d3 = d3_by_iri.get("d3f:" + row["def_tech"]["value"].split("#")[-1])
        if not d3:
            skipped["unknown_d3_technique"] += 1
            continue
        art = row.get("def_artifact_label", {}).get("value")
        grounds[(d3, shelf_pk, row["off_tech_id"]["value"])].add(art)
    index = {pk: _attack_index(pk) for pk in set(ATTACK_PIN.values())}
    for (d3, shelf_pk, tid), arts in sorted(grounds.items()):
        live, repl = index[shelf_pk]
        note = None
        if tid not in live:
            new = repl.get(tid)
            while new and new not in live and new in repl:
                new = repl[new]
            if not new or new not in live:
                skipped["attack_id_not_in_pin"] += 1
                continue
            if (d3, shelf_pk, new) in grounds:
                skipped["revoked_id_already_mapped"] += 1
                continue
            note, tid = f"D3FEND maps {tid}, revoked in ATT&CK; replaced by {new}", new
            skipped["revoked_id_followed"] += 1
        xw.e("counters", d3, f"{shelf_pk}:{tid}", "AttackTechnique", src_pk=XW, dst_pk=shelf_pk,
             grounding="; ".join(sorted(a for a in arts if a)[:8]) or None, rationale=note)
    xdocs = xw.docs(drop_dangling=False)
    meta = {shelf: shelf_meta(src, "ontology"), XW: {**shelf_meta(src, "mappings"), "publisher": "MITRE D3FEND"}}
    return LoadResult({shelf: docs, XW: xdocs},
                      {"skipped": dict(skipped), "verbs": dict(verbs.most_common(12)), "attack_pin": ATTACK_PIN}, meta)
