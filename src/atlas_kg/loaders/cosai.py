"""CoSAI Telemetry RFC 0.6 and its companion data (cosai-oasis/ws2-defenders, pinned commit),
plus the CoSAI Risk Map (cosai-oasis/secure-ai-tooling, pinned commit).

Read from the YAML the published documents are generated from (telemetry/build-telemetry/data):
fields.yaml, sections.yaml, patterns.yaml, attacks/*.yaml, mapping.yaml.

Partitions:
  cosai-rfc@0.6 (T0)        RfcDocument, RfcStep, RfcField, CorpusAttack, CorrelationPattern;
                             step_has_field, attack_uses_field, caught_by, pattern_requires,
                             pattern_enriches, same_incident_as
  cosai-riskmap@37e7bed (T0) RmRisk, RmControl, RmComponent; mitigates, control_for_component
  xw:cosai-xm@0.6 (T1)       Correspondence (one per field x publication), Ask, ProposedConstruct;
                             correspondence_of, carried_by, closed_by, proposes, helps_implement,
                             and the derived shortcut carries_field (construct -> RfcField)
  xw:cosai-ad@0.6 (T1)       tagged_on (attack -> ATLAS technique, pinned to ATLAS v2026.08, E1),
                             involves_risk (attack -> Risk Map risk), emitted_by (field -> component)

Publications without a T0 shelf in Phase 1 (AITF, ODIS) keep their construct names in the
Correspondence summary only; no edges are made for them.
"""
from __future__ import annotations

import re
from collections import Counter

import yaml

from .base import Builder, LoadResult, shelf_meta, source

RFC, RM = "cosai-rfc@0.6", "cosai-riskmap@37e7bed"
XM, AD = "xw:cosai-xm@0.6", "xw:cosai-ad@0.6"
DATA = "telemetry/build-telemetry/data/"
SHELVES = {"ocsf": "ocsf@1.9.0", "otel_genai": "otel-genai@e07f4eb", "otel_semconv": "otel-semconv@v1.44.0"}
ATLAS_PIN = "atlas@v2026.08"
AML = re.compile(r"AML\.T\d{4}(?:\.\d{3})?")


def _text(x) -> str:
    """Risk Map descriptions are nested lists of paragraphs (and sometimes bullet sub-lists)."""
    if x is None:
        return ""
    if isinstance(x, str):
        return x
    if isinstance(x, list):
        return " ".join(_text(i) for i in x)
    if isinstance(x, dict):
        return " ".join(_text(v) for v in x.values())
    return str(x)


def _read_rfc(src) -> dict:
    out = {"attacks": []}
    for rel, raw in src.tar_members("repo_tarball", lambda p: p.startswith(DATA) and p.endswith(".yaml")):
        name = rel[len(DATA):]
        if name.startswith("attacks/"):
            out["attacks"].append(yaml.safe_load(raw))
        elif "/" not in name:
            out[name.removesuffix(".yaml")] = yaml.safe_load(raw)
    out["attacks"].sort(key=lambda a: a["id"])
    return out


def _resolver(known: dict[str, dict[str, str]]):
    """known: shelf -> {vertex id -> label}. Returns resolve(pub, construct) -> (id, label, shelf) | None."""
    ocsf = known.get(SHELVES["ocsf"], {})
    cls_by_name = {}
    for i, lbl in ocsf.items():
        if lbl == "OcsfClass":
            cls_by_name[i] = i

    def r(pub: str, c: str):
        if pub == "ocsf":
            sh = SHELVES["ocsf"]
            kind, _, name = c.partition(":")
            cand = {"class": [f"{sh}:class:{name}"] + ([f"{sh}:class:{known.get('_ocsf_class_uid', {}).get(name)}"]
                                                    if known.get("_ocsf_class_uid", {}).get(name) else []),
                    "object": [f"{sh}:object:{name}"], "profile": [f"{sh}:profile:{name}"],
                    "attribute": [f"{sh}:attr:dictionary.{name}"]}.get(kind, [])
            for i in cand:
                if i in ocsf:
                    return i, ocsf[i], sh
            return None
        if pub == "otel":
            for sh in (SHELVES["otel_genai"], SHELVES["otel_semconv"]):
                ids = known.get(sh, {})
                for k in (f"attr:{c}", f"metric:{c}", f"event:{c}", f"span:{c}"):
                    i = f"{sh}:{k}"
                    if i in ids:
                        return i, ids[i], sh
        return None
    return r


def load(shelf: str = RFC, *, known: dict[str, dict[str, str]] | None = None) -> LoadResult:
    """known: ids of already-built OCSF / OTel / ATLAS shelves, used to resolve construct and technique
    references. When None, the needed loaders are run here (a few seconds)."""
    src, rm_src = source(RFC), source(RM)
    if known is None:
        from . import atlas, ocsf, otel
        known = {}
        o = ocsf.load(SHELVES["ocsf"]).parts[SHELVES["ocsf"]]
        known[SHELVES["ocsf"]] = {d["id"]: d["label"] for d in o if d["doc_type"] == "vertex"}
        for sh in (SHELVES["otel_semconv"], SHELVES["otel_genai"]):
            known[sh] = {d["id"]: d["label"] for d in otel.load(sh).parts[sh] if d["doc_type"] == "vertex"}
        known[ATLAS_PIN] = {d["id"]: d["label"] for d in atlas.load(ATLAS_PIN).parts[ATLAS_PIN]
                            if d["doc_type"] == "vertex"}
        known["_ocsf_class_uid"] = _ocsf_class_names(SHELVES["ocsf"])
    d = _read_rfc(src)
    stats = Counter()

    # ---------------- T0: RFC
    b = Builder.for_shelf(src, "repo_tarball")
    doc = b.v("RfcDocument", "rfc", name="CoSAI Telemetry RFC 0.6 (agentic AI telemetry fields)")
    del doc
    fields = {f["id"]: f for f in d["fields"]}
    for f in d["fields"]:
        b.v("RfcField", f"field:{f['id']}", name=f.get("name"), summary=f.get("records"), field_tier=f.get("tier"),
            field_role=f.get("role"), record=f.get("record"), origin=f.get("origin"))
    for pos, st in enumerate(d["sections"]["field_steps"]):
        sid = b.v("RfcStep", f"step:{st['number']}", name=f"{st['number']} {st.get('title', '')}".strip(), position=pos)
        for fid in st.get("fields") or []:
            if fid in fields:
                b.e("step_has_field", sid, b.vid(f"field:{fid}"), "RfcField")
    for a in d["attacks"]:
        aid = b.v("CorpusAttack", f"attack:{a['id']}", name=a.get("name"), summary=a.get("what_happened"))
        for f in a.get("fields") or []:
            fid, grounding = (f, None) if isinstance(f, str) else (f.get("field"), f.get("grounding"))
            if fid in fields:
                b.e("attack_uses_field", aid, b.vid(f"field:{fid}"), "RfcField", grounding=grounding)
        for other in a.get("same_incident_as") or []:
            b.e("same_incident_as", aid, b.vid(f"attack:{other}"), "CorpusAttack")
    for p in d["patterns"]:
        pid = b.v("CorrelationPattern", f"pattern:{p['id']}", name=p.get("name"), summary=p.get("indicates"),
                  stage=p.get("stage"))
        for at in p.get("catches") or []:
            b.e("caught_by", b.vid(f"attack:{at}"), pid, "CorrelationPattern")
        for at in p.get("catches_analogical") or []:
            b.e("caught_by", b.vid(f"attack:{at}"), pid, "CorrelationPattern", grounding="analogical")
        for fid in p.get("requires") or []:
            b.e("pattern_requires", pid, b.vid(f"field:{fid}"), "RfcField")
        for fid in p.get("enriches") or []:
            b.e("pattern_enriches", pid, b.vid(f"field:{fid}"), "RfcField")
    rfc_docs = b.docs()

    # ---------------- T0: Risk Map
    rb = Builder.for_shelf(rm_src, "risks")
    risks = rm_src.yaml("risks")["risks"]
    controls = rm_src.yaml("controls")["controls"]
    comps = rm_src.yaml("components")["components"]
    for r in risks:
        rb.v("RmRisk", r["id"], name=r.get("title"), summary=_text(r.get("shortDescription")))
    for c in comps:
        rb.v("RmComponent", c["id"], name=c.get("title"), summary=_text(c.get("description")))
    for c in controls:
        cid = rb.v("RmControl", c["id"], name=c.get("title"), summary=_text(c.get("description")))
        for r in c.get("risks") or []:
            rb.e("mitigates", cid, rb.vid(r), "RmRisk")
        for comp in c.get("components") or []:
            rb.e("control_for_component", cid, rb.vid(comp), "RmComponent")
    rm_docs = rb.docs()
    rm_ids = {x["id"] for x in rm_docs if x["doc_type"] == "vertex"}

    # ---------------- T1: XM crosswalk
    resolve = _resolver(known)
    xm = Builder("cosai-xm", "0.6", XM, tier="T1", authority="cosai", source_uri=src.urls["repo_tarball"],
                 source_sha256=src.sha["repo_tarball"])
    asks = {a["id"]: a for a in d["mapping"]["asks"]}
    for a in d["mapping"]["asks"]:
        aid = xm.v("Ask", f"ask:{a['id']}", name=a["id"], summary=a.get("summary"), publication=a.get("publication"))
        for pc in a.get("proposes") or []:
            pcid = xm.v("ProposedConstruct", f"proposed:{a.get('publication')}:{pc}", name=pc,
                        publication=a.get("publication"))
            xm.e("proposes", aid, pcid, "ProposedConstruct")
    for fid, per in d["mapping"]["fields"].items():
        f = fields.get(fid)
        if not f:
            stats["mapping_unknown_field"] += 1
            continue
        rfc_field = f"{RFC}:field:{fid}"
        for pub in ("ocsf", "otel", "aitf", "odis"):
            m = per.get(pub)
            if not isinstance(m, dict):
                continue
            cons = m.get("constructs") or []
            summary = "; ".join(cons) if cons else None
            if m.get("note"):
                summary = ((summary + " | ") if summary else "") + str(m["note"])
            cid = xm.v("Correspondence", f"corr:{pub}-{fid}", name=f"{fid} in {pub}", summary=summary,
                       publication=pub, coverage=m.get("coverage"), field_tier=f.get("tier"), gap=m.get("gap"))
            xm.e("correspondence_of", cid, rfc_field, "RfcField", dst_pk=RFC)
            for ask in m.get("asks") or []:
                if ask in asks:
                    xm.e("closed_by", cid, xm.vid(f"ask:{ask}"), "Ask")
                else:
                    stats["unknown_ask"] += 1
            for c in cons:
                hit = resolve(pub, c)
                if not hit:
                    stats[f"construct_unresolved:{pub}"] += 1
                    continue
                tid, tlabel, tshelf = hit
                xm.e("carried_by", cid, tid, tlabel, dst_pk=tshelf)
                if m.get("coverage") in ("covered", "partial"):
                    xm.e("carries_field", tid, rfc_field, "RfcField", src_pk=XM, dst_pk=RFC, derived=True,
                         coverage=m.get("coverage"))
                stats[f"construct_resolved:{pub}"] += 1
        for ctl in per.get("controls") or []:
            tid = f"{RM}:{ctl}"
            if tid in rm_ids:
                xm.e("helps_implement", rfc_field, tid, "RmControl", src_pk=XM, dst_pk=RM)
            else:
                stats["control_unresolved"] += 1
    xm_docs = xm.docs(drop_dangling=False)

    # ---------------- T1: AD crosswalk
    ad = Builder("cosai-ad", "0.6", AD, tier="T1", authority="cosai", source_uri=src.urls["repo_tarball"],
                 source_sha256=src.sha["repo_tarball"])
    atlas_ids = known.get(ATLAS_PIN, {})
    for a in d["attacks"]:
        aid = f"{RFC}:attack:{a['id']}"
        tags = set(a.get("atlas") or []) | set(AML.findall(a.get("atlas_text") or ""))
        for t in sorted(tags):
            tid = f"{ATLAS_PIN}:{t}"
            if atlas_ids and tid not in atlas_ids:
                stats["atlas_tag_not_in_pin"] += 1
                continue
            ad.e("tagged_on", aid, tid, "AtlasTechnique", src_pk=AD, dst_pk=ATLAS_PIN)
        for r in a.get("risks") or []:
            if f"{RM}:{r}" in rm_ids:
                ad.e("involves_risk", aid, f"{RM}:{r}", "RmRisk", src_pk=AD, dst_pk=RM)
            else:
                stats["risk_unresolved"] += 1
    for f in d["fields"]:
        for comp in f.get("emitted_by") or []:
            if f"{RM}:{comp}" in rm_ids:
                ad.e("emitted_by", f"{RFC}:field:{f['id']}", f"{RM}:{comp}", "RmComponent", src_pk=AD, dst_pk=RM)
            else:
                stats["component_unresolved"] += 1
    ad_docs = ad.docs(drop_dangling=False)

    meta = {RFC: shelf_meta(src, "repo_tarball"), RM: shelf_meta(rm_src, "risks"),
            XM: {**shelf_meta(src, "repo_tarball"), "publisher": "CoSAI WS2"},
            AD: {**shelf_meta(src, "repo_tarball"), "publisher": "CoSAI WS2"}}
    return LoadResult({RFC: rfc_docs, RM: rm_docs, XM: xm_docs, AD: ad_docs}, dict(stats), meta)


def _ocsf_class_names(shelf: str) -> dict[str, int]:
    s = source(shelf).json("schema")
    return {name: int(c["uid"]) for name, c in s["classes"].items()}
