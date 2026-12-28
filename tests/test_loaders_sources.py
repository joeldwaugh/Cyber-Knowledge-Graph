"""Loaders against the pinned public files (marker: sources). Run tools/fetch_sources.py first.
Builds real shelves, stages and promotes them into the in-memory store, then runs the framework
templates on real data."""
import json

import pytest

from atlas_kg.loaders import base, registry
from atlas_kg.memstore import MemContainer
from atlas_kg.promote import promote_change_set, seed_policy
from atlas_kg.shelf import stage
from atlas_kg.store import Containers
from atlas_kg.traverse import (atlas_detections, clear_pointer_cache, d3fend_tools, framework_status, must_gaps,
                               ocsf_class_fields)

pytestmark = pytest.mark.sources


def _have(shelf):
    """True if the shelf's pinned files are downloaded and match sources/fetched.lock.json.
    Missing files or pin drift mean the shelf is not usable, so the sources tests skip. This runs at
    collection time, so it must never raise: a drifted local cache must not break the whole run."""
    try:
        base.source(shelf)
        return True
    except (FileNotFoundError, base.PinDrift):
        return False


need = pytest.mark.skipif(not all(_have(s) for s in ("attack-ent@v20.0", "atlas@v2026.08", "atlas@v2026.12",
                                                       "d3fend@1.6.0", "ocsf@1.9.0", "cosai-rfc@0.6",
                                                       "nist80053@5.2.0")),
                          reason="public sources not downloaded (python tools/fetch_sources.py)")


@need
@pytest.mark.parametrize("shelf,expect", [
    ("attack-ent@v20.0", {"vertex:AttackDetectionStrategy": 703, "vertex:AttackAnalytic": 1770,
                          "vertex:AttackDataComponent": 106, "vertex:AttackTactic": 15}),
    ("attack-mob@v20.0", {"vertex:AttackDetectionStrategy": 124, "vertex:AttackAnalytic": 211,
                          "vertex:AttackDataComponent": 29}),
    ("attack-ics@v20.0", {"vertex:AttackDetectionStrategy": 106, "vertex:AttackAnalytic": 302,
                          "vertex:AttackDataComponent": 36, "vertex:AttackAsset": 18}),
    ("atlas@v2026.12", {"vertex:AtlasTactic": 17, "vertex:AtlasTechnique": 240,
                        "vertex:AtlasMitigation": 44, "vertex:AtlasCaseStudy": 85}),
    ("nist80053@5.2.0", {"vertex:NistBaseline": 4, "edge:includes_control": 149 + 287 + 370 + 96}),
    ("ocsf@1.9.0", {"vertex:OcsfCategory": 8, "vertex:OcsfProfile": 15}),
])
def test_counts_match_publisher(shelf, expect):
    got = base.counts(registry.load(shelf).parts[shelf])
    for k, v in expect.items():
        assert got.get(k) == v, (k, got.get(k), v)


@need
def test_pin_drift_detected(tmp_path, monkeypatch):
    lock = json.loads(base.FETCHED.read_text())
    lock["atlas@v2026.08"]["data"]["sha256"] = "0" * 64
    fake = tmp_path / "fetched.lock.json"
    fake.write_text(json.dumps(lock))
    monkeypatch.setattr(base, "FETCHED", fake)
    with pytest.raises(base.PinDrift):
        base.source("atlas@v2026.08")


@need
def test_stage_promote_and_query_real_shelves():
    clear_pointer_cache()
    fw = MemContainer("frameworks")
    seed_policy(fw, approvers=["owner@example.org"])
    parts = {}
    for sh in ("atlas@v2026.08", "d3fend@1.6.0", "ocsf@1.9.0", "cosai-rfc@0.6"):
        r = registry.load(sh)
        for p, docs in r.parts.items():
            parts[p] = (docs, r.meta.get(p) or {})
    for p, (docs, m) in parts.items():
        f, v = p.rsplit("@", 1)
        cs = stage(fw, framework=f, version=v, docs=docs, staged_by="build@example.org", publisher=m.get("publisher"),
                   released=m.get("released"), source_format=m.get("source_format"), source_uri=m.get("source_uri"))
        promote_change_set(fw, cs["id"], approver_identity="owner@example.org")
    c = Containers(frameworks=fw, tools=MemContainer("tools"), estate=None)
    s = framework_status(c, "ocsf")
    assert s["current"] == "1.9.0" and s["shelves"]["ocsf@1.9.0"]["locked"] is True
    q2 = ocsf_class_fields(c, 2004)                 # OCSF class -> CoSAI fields it can carry
    assert q2["fields"], q2
    q3 = d3fend_tools(c, "D3-NTA")                  # D3FEND technique -> artifacts (no tool cards here)
    assert q3["artifacts"], q3                       # artifacts sit on the narrower techniques
    q4 = atlas_detections(c, "AML.T0051")           # ATLAS -> corpus attacks -> patterns -> fields
    assert q4["corpus_attacks"] and q4["fields"]
    q5 = must_gaps(c)                               # MUST fields OCSF can't carry, with asks
    assert q5["gaps"] and any(g["asks"] for g in q5["gaps"])
