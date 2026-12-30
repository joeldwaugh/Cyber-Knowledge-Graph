"""OpenTelemetry semantic conventions: core (open-telemetry/semantic-conventions, tag v1.44.0) and
GenAI (open-telemetry/semantic-conventions-genai, pinned commit; definition/2 format).

Vertices: OtelAttribute (attr:<key>), OtelOperation (span:<type>), OtelMetric (metric:<name>),
OtelEvent (event:<name>). Edges: attribute_in_group (signal -> attribute, props.requirement).
Attribute groups are resolved (ref_group, extends) so each span / metric / event points straight at
its attributes. References to attributes defined in another shelf (e.g. GenAI spans using core
server.address) point at that shelf (dst_pk).
"""
from __future__ import annotations

from collections import Counter

import yaml

from .base import Builder, LoadResult, result_for, source

CORE = "otel-semconv@v1.44.0"


def _req(r) -> str | None:
    if r is None:
        return None
    if isinstance(r, str):
        return r
    if isinstance(r, dict):
        return next(iter(r.keys()))
    return str(r)


def _stability(o: dict) -> str | None:
    if o.get("deprecated"):
        return "deprecated"
    return o.get("stability")


def build(src, *, core_attrs: set[str] | None = None) -> tuple[list[dict], dict]:
    b = Builder.for_shelf(src, "tarball")
    files = [(p, yaml.safe_load(raw)) for p, raw in src.tar_members(
        "tarball", lambda p: p.startswith("model/") and p.endswith((".yaml", ".yml")) and "manifest" not in p)]
    attrs: dict[str, dict] = {}
    groups: dict[str, dict] = {}
    signals: list[tuple[str, str, dict]] = []    # (label, key, obj)
    for _p, d in files:
        if not isinstance(d, dict):
            continue
        for a in d.get("attributes") or []:                 # definition/2 registry
            if "key" in a:
                attrs[a["key"]] = a
        for g in d.get("attribute_groups") or []:
            groups[g["id"]] = g
        for s in d.get("spans") or []:
            signals.append(("OtelOperation", f"span:{s['type']}", s))
        for m in d.get("metrics") or []:
            signals.append(("OtelMetric", f"metric:{m['name']}", m))
        for e in d.get("events") or []:
            signals.append(("OtelEvent", f"event:{e['name']}", e))
        for g in d.get("groups") or []:                      # classic format
            groups[g["id"]] = g
            t = g.get("type")
            for a in g.get("attributes") or []:
                if "id" in a and t == "attribute_group":
                    attrs[a["id"]] = a
            if t == "span":
                signals.append(("OtelOperation", f"span:{g['id'].removeprefix('span.')}", g))
            elif t == "metric":
                signals.append(("OtelMetric", f"metric:{g['metric_name']}", g))
            elif t == "event":
                signals.append(("OtelEvent", f"event:{g.get('name') or g['id'].removeprefix('event.')}", g))

    for k, a in attrs.items():
        t = a.get("type")
        b.v("OtelAttribute", f"attr:{k}", name=k, summary=a.get("brief"),
            otel_type=t if isinstance(t, str) else ("enum" if isinstance(t, dict) else None), stability=_stability(a))

    def resolve(obj: dict, seen: set) -> dict[str, str | None]:
        out: dict[str, str | None] = {}
        if obj.get("extends") and obj["extends"] in groups and obj["extends"] not in seen:
            seen.add(obj["extends"])
            out.update(resolve(groups[obj["extends"]], seen))
        for a in obj.get("attributes") or []:
            if "ref_group" in a and a["ref_group"] in groups and a["ref_group"] not in seen:
                seen.add(a["ref_group"])
                out.update(resolve(groups[a["ref_group"]], seen))
            elif "ref" in a:
                out[a["ref"]] = _req(a.get("requirement_level"))
            elif "id" in a:
                out[a["id"]] = _req(a.get("requirement_level"))
        return out

    stats = Counter()
    for label, key, o in signals:
        extra = {}
        if label == "OtelMetric":
            extra = {"instrument": o.get("instrument"), "unit": o.get("unit")}
        sid = b.v(label, key, name=key.split(":", 1)[1], summary=o.get("brief"), stability=_stability(o), **extra)
        for a, req in resolve(o, set()).items():
            if a in attrs:
                b.e("attribute_in_group", sid, b.vid(f"attr:{a}"), "OtelAttribute", requirement=req)
            elif core_attrs is not None and a in core_attrs and src.shelf != CORE:
                b.e("attribute_in_group", sid, f"{CORE}:attr:{a}", "OtelAttribute", dst_pk=CORE, requirement=req)
                stats["refs_to_core"] += 1
            else:
                stats["unresolved_refs"] += 1
    return b.docs(), {"attributes": len(attrs), "signals": len(signals), **stats}


def load(shelf: str) -> LoadResult:
    src = source(shelf)
    core = None
    if shelf != CORE:
        core = {d["key"].removeprefix("attr:") for d in load(CORE).parts[CORE] if d.get("label") == "OtelAttribute"}
    docs, info = build(src, core_attrs=core)
    return result_for(src, docs, info, "tarball")
