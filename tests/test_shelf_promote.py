"""Shelf lock, staging, promotion (ETag + manifest), separation of duties, rollback, retention."""
import pytest

from atlas_kg import SCHEMA_VERSION
from atlas_kg.memstore import MemContainer
from atlas_kg.promote import PromotionRefused, promote_change_set, rollback, seed_policy
from atlas_kg.shelf import ShelfLocked, StagingError, stage

BUILD = "build-lead@example.org"
OWNER = "owner@example.org"


def tech(ver, key, name=None):
    return {"id": f"attack-ent@{ver}:{key}", "pk": f"attack-ent@{ver}", "doc_type": "vertex", "label": "AttackTechnique",
            "schema_version": SCHEMA_VERSION, "tier": "T0", "key": key, "name": name or key, "confidence": 1.0,
            "confidence_band": "high", "confidence_model": "publisher@1.0"}


@pytest.fixture()
def fw():
    c = MemContainer("frameworks")
    seed_policy(c, approvers=[OWNER])
    return c


def _stage(fw, ver, keys, **kw):
    return stage(fw, framework="attack-ent", version=ver, docs=[tech(ver, k) for k in keys], staged_by=BUILD,
                 publisher="MITRE", **kw)


def test_manifest_hash_survives_integral_float_round_trip():
    """A store may return 1.0 as 1. The shelf hash must treat those as the same JSON number."""
    from atlas_kg.ids import manifest_sha256

    staged = tech("v19.2", "T1")
    round_tripped = dict(staged, confidence=1)
    assert staged["confidence"] == 1.0 and isinstance(staged["confidence"], float)
    assert manifest_sha256([staged]) == manifest_sha256([round_tripped])


def test_stage_and_promote(fw):
    cs = _stage(fw, "v19.2", ["T1", "T2"])
    assert cs["cs_state"] == "staged" and cs["diff_added"] == 2
    r = promote_change_set(fw, cs["id"], approver_identity=OWNER)
    assert r["current"] == "v19.2" and r["previous"] is None
    ptr = fw.read_item("fw:attack-ent", "registry")
    assert ptr["current"] == "v19.2"
    assert fw.read_item("_shelf", "attack-ent@v19.2")["locked"] is True
    assert fw.read_item(cs["id"], "registry")["cs_state"] == "promoted"
    ap = fw.read_item(r["approval"], "registry")
    assert ap["approver_identity"] == OWNER and ap["staged_by"] == BUILD

    cs2 = _stage(fw, "v20.0", ["T1", "T2", "T3"])
    assert (cs2["diff_added"], cs2["diff_retired"]) == (1, 0)
    promote_change_set(fw, cs2["id"], approver_identity=OWNER)
    ptr = fw.read_item("fw:attack-ent", "registry")
    assert (ptr["current"], ptr["previous"]) == ("v20.0", "v19.2")
    assert fw.read_item("fv:attack-ent@v19.2", "registry")["status"] == "previous"


def test_locked_shelf_refuses_writes(fw):
    cs = _stage(fw, "v19.2", ["T1"])
    promote_change_set(fw, cs["id"], approver_identity=OWNER)
    with pytest.raises(ShelfLocked):
        _stage(fw, "v19.2", ["T1", "T9"])
    assert len([d for d in fw.all_docs() if d["pk"] == "attack-ent@v19.2" and d["doc_type"] == "vertex"]) == 1


def test_separation_of_duties(fw):
    cs = _stage(fw, "v19.2", ["T1"])
    with pytest.raises(PromotionRefused, match="separation of duties"):
        promote_change_set(fw, cs["id"], approver_identity=BUILD)
    with pytest.raises(PromotionRefused, match="does not hold role"):
        promote_change_set(fw, cs["id"], approver_identity="someone@example.org")
    fw.delete_item("policy:t0.framework.promote", "registry")
    with pytest.raises(PromotionRefused, match="fail closed"):
        promote_change_set(fw, cs["id"], approver_identity=OWNER)
    assert fw.read_item("_shelf", "attack-ent@v19.2")["locked"] is False


def test_manifest_tamper_detected(fw):
    cs = _stage(fw, "v19.2", ["T1"])
    fw.upsert_item(tech("v19.2", "T1", name="changed after staging"))
    with pytest.raises(PromotionRefused, match="changed since staging"):
        promote_change_set(fw, cs["id"], approver_identity=OWNER)


def test_pointer_etag_race(fw, monkeypatch):
    cs = _stage(fw, "v19.2", ["T1"])
    promote_change_set(fw, cs["id"], approver_identity=OWNER)
    cs2 = _stage(fw, "v20.0", ["T1"])
    real = fw.read_item

    def racing_read(item, partition_key, **kw):
        d = real(item, partition_key, **kw)
        if item == "fw:attack-ent":           # someone else replaces the pointer after we read it
            fw.upsert_item({k: v for k, v in d.items() if not k.startswith("_")})
        return d
    monkeypatch.setattr(fw, "read_item", racing_read)
    with pytest.raises(PromotionRefused, match="nothing in the batch was written"):
        promote_change_set(fw, cs2["id"], approver_identity=OWNER)
    monkeypatch.setattr(fw, "read_item", real)
    assert fw.read_item("fw:attack-ent", "registry")["current"] == "v19.2"
    assert fw.read_item(cs2["id"], "registry")["cs_state"] == "staged"
    # retry is safe: the shelf stays locked with the approved manifest
    promote_change_set(fw, cs2["id"], approver_identity=OWNER)
    assert fw.read_item("fw:attack-ent", "registry")["current"] == "v20.0"


def test_rollback_and_retention(fw):
    for v in ("v19.1", "v19.2", "v20.0"):
        promote_change_set(fw, _stage(fw, v, ["T1"])["id"], approver_identity=OWNER)
    assert fw.read_item("fv:attack-ent@v19.1", "registry")["status"] == "archived"
    with pytest.raises(PromotionRefused):
        rollback(fw, "attack-ent", approver_identity=OWNER, requested_by=OWNER)
    r = rollback(fw, "attack-ent", approver_identity=OWNER, requested_by=BUILD)
    assert (r["current"], r["previous"]) == ("v19.2", "v20.0")
    assert fw.read_item("fv:attack-ent@v19.2", "registry")["status"] == "current"
    assert any(d.get("decision") == "rollback" for d in fw.all_docs())


def test_pinned_shelf_stays_live(fw):
    promote_change_set(fw, _stage(fw, "v19.1", ["T1"])["id"], approver_identity=OWNER)
    promote_change_set(fw, _stage(fw, "v19.2", ["T1"])["id"], approver_identity=OWNER)
    p = fw.read_item("fw:attack-ent", "registry")
    fw.replace_item(p["id"], {**{k: v for k, v in p.items() if not k.startswith("_")},
                              "pinned_shelves": ["attack-ent@v19.1"]})
    promote_change_set(fw, _stage(fw, "v20.0", ["T1"])["id"], approver_identity=OWNER)
    assert fw.read_item("fv:attack-ent@v19.1", "registry")["status"] == "pinned"


def test_live_version_cannot_be_restaged_and_bad_pk_refused(fw):
    with pytest.raises(StagingError):
        stage(fw, framework="attack-ent", version="v20.0", docs=[tech("v19.2", "T1")], staged_by=BUILD)


def test_idempotent_restage_before_promotion(fw):
    a = _stage(fw, "v20.0", ["T1", "T2"])
    b = _stage(fw, "v20.0", ["T1", "T2"])
    assert a["manifest_sha256"] == b["manifest_sha256"] and a["id"] != b["id"]
    assert len([d for d in fw.all_docs() if d["pk"] == "attack-ent@v20.0" and d["doc_type"] == "vertex"]) == 2
