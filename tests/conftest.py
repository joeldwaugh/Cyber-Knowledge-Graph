"""Shared fixtures: an in-memory stand-in for the three containers, loaded with the SYNTHETIC
example estate and tool cards, with mirrors produced by the real mirror job."""
from __future__ import annotations

import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from atlas_kg import SCHEMA_VERSION  # noqa: E402
from atlas_kg.ids import OPEN, edge_id  # noqa: E402
from atlas_kg.memstore import MemDatabase  # noqa: E402
from atlas_kg.mirror import apply_changes  # noqa: E402
from atlas_kg.store import Containers  # noqa: E402
from atlas_kg.templates.estate_sync import ExampleFileAdapter, sync  # noqa: E402
from atlas_kg.templates.tool_cards import sync_cards  # noqa: E402
from atlas_kg.traverse import clear_pointer_cache  # noqa: E402

EX = ROOT / "examples" / "synthetic"


def read_vertex_any(db):
    def rv(i, pk):
        for c in (db.estate, db.tools, db.frameworks):
            try:
                return c.read_item(item=i, partition_key=pk)
            except Exception:  # noqa: BLE001
                continue
        return None
    return rv


def run_mirror_job(db) -> dict:
    total = {"mirrors": 0, "refreshed": 0}
    conts = {"estate": db.estate, "tools": db.tools, "frameworks": db.frameworks}
    for name in ("estate", "tools"):
        c = getattr(db, name)
        docs, _ = c.changes_since(getattr(c, "_mirror_lsn", 0))
        c._mirror_lsn = max([d["_lsn"] for d in docs] + [getattr(c, "_mirror_lsn", 0)])
        s = apply_changes(docs, containers=conts, source_container=name, read_vertex=read_vertex_any(db))
        for k in total:
            total[k] += s[k]
    # mirror writes are themselves changes; skip them next time
    for name in ("estate", "tools"):
        c = getattr(db, name)
        c._mirror_lsn = max([d["_lsn"] for d in c.items.values()] + [0])
    return total


def F(i, pk, label, **kw):
    return dict(id=i, pk=pk, doc_type="vertex", label=label, schema_version=SCHEMA_VERSION, tier="T0",
                key=i.split(":", 1)[1], name=kw.pop("name", i), confidence=1.0, confidence_band="high",
                confidence_model="publisher@1.0", **kw)


def FE(src, pk, label, dst, dst_pk, dst_label, derived=False, owner_tier="T1", **props):
    e = dict(id=edge_id(label, src, dst, "1970-01-01"), pk=pk, doc_type="edge", label=label,
             schema_version=SCHEMA_VERSION, src=src, src_pk=pk, dst=dst, dst_pk=dst_pk, dst_label=dst_label,
             dst_name=dst, derived=derived, owner_tier=owner_tier, valid_from="1970-01-01", valid_to=OPEN,
             confidence=1.0, confidence_band="high", authority="publisher")
    if props:
        e["props"] = props
    return e


def framework_fixture_docs() -> list[dict]:
    """Tiny hand-made framework slice (pointers + crosswalk edges) for template tests."""
    P = lambda fw, cur, prev=None: {k: v for k, v in dict(  # noqa: E731
        id=f"fw:{fw}", pk="registry", doc_type="pointer", label="FrameworkPointer", schema_version=SCHEMA_VERSION,
        framework=fw, current=cur, previous=prev).items() if v is not None}
    xm, ad, rfc = "xw:cosai-xm@0.6", "xw:cosai-ad@0.6", "cosai-rfc@0.6"
    return [
        P("attack-ent", "v20.0", "v19.2"), P("ocsf", "1.9.0"), P("d3fend", "1.6.0"),
        FE("ocsf@1.9.0:class:6003", xm, "carries_field", "cosai-rfc@0.6:field:F12", rfc, "RfcField", derived=True,
           coverage="partial"),
        FE("d3fend@1.6.0:D3-NTA", "d3fend@1.6.0", "acts_on", "d3fend@1.6.0:NetworkTraffic", "d3fend@1.6.0", "D3Artifact",
           owner_tier="T0", verb="analyzes"),
        FE("d3fend@1.6.0:NetworkTraffic", "xw:org-d3-ocsf@1", "recorded_by", "ocsf@1.9.0:class:4001", "ocsf@1.9.0",
           "OcsfClass"),
        FE("cosai-rfc@0.6:attack:A1", ad, "tagged_on", "atlas@v2026.08:AML.T0051", "atlas@v2026.08", "AtlasTechnique"),
        FE("cosai-rfc@0.6:attack:A1", rfc, "caught_by", "cosai-rfc@0.6:pattern:P3", rfc, "CorrelationPattern",
           owner_tier="T0"),
        FE("cosai-rfc@0.6:pattern:P3", rfc, "pattern_requires", "cosai-rfc@0.6:field:F12", rfc, "RfcField",
           owner_tier="T0"),
        dict(F("xw:cosai-xm@0.6:corr:ocsf-F20", xm, "Correspondence", publication="ocsf", coverage="none",
               field_tier="MUST", gap="no slot for the model id"), tier="T1"),
        FE("xw:cosai-xm@0.6:corr:ocsf-F20", xm, "closed_by", "xw:cosai-xm@0.6:ask:ocsf-1", xm, "Ask"),
    ]


@pytest.fixture()
def db():
    clear_pointer_cache()
    d = MemDatabase()
    sync(d.estate, ExampleFileAdapter(EX / "estate-example.json"), now="2026-10-29T00:00:00Z")
    sync_cards(d.tools, json.loads((EX / "tools-example.json").read_text())["documents"])
    for doc in framework_fixture_docs():
        d.frameworks.upsert_item(doc)
    run_mirror_job(d)
    return d


@pytest.fixture()
def conts(db):
    return Containers(frameworks=db.frameworks, tools=db.tools, estate=db.estate)
