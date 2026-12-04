"""Mirror job, estate sync template, confidence scoring, coverage job."""
import copy

from atlas_kg.confidence import Evidence, Sighting, SourceTrustRule, score
from atlas_kg.mirror import mirror_for
from atlas_kg.templates.coverage_job import evaluate
from atlas_kg.templates.estate_sync import ExampleFileAdapter, Record, sync

from conftest import EX, run_mirror_job


def mirrors(c):
    return sorted((d["label"], d["src"], d["dst"]) for d in c.all_docs() if d.get("derived") and d.get("mirror_of"))


def test_mirrors_built(db):
    m = mirrors(db.estate)
    assert ("impacts", "ci:example:db01", "si:example:app1") in m          # reverse of runs_on
    assert ("impacts", "si:example:app1", "bs:example:fares") in m         # forward of realizes
    assert ("zone_contains", "zone:internet", "ep:example:1") in m
    assert ("privileged_on", "ci:example:db01", "grp:example:admins") in m
    assert not any(x[0] == "privileged_on" and x[2] == "sp:example:etl" for x in m)  # non-privileged: no mirror
    t = mirrors(db.tools)
    assert ("detected_by", "attack-ent@v20.0:T1059.001", "tool:example:edr") in t
    d = next(x for x in db.tools.all_docs() if x["label"] == "detected_by" and x["dst"] == "tool:example:edr")
    assert d["pk"] == "attack-ent@v20.0:T1059.001" and d["dst_pk"] == "tools:endpoint"


def test_mirror_job_idempotent_and_rebuild_equal(db):
    before = copy.deepcopy(mirrors(db.estate))
    for d in db.estate.all_docs():  # touch every primary again
        if d["doc_type"] == "edge" and not d["derived"]:
            db.estate.upsert_item({k: v for k, v in d.items() if not k.startswith("_")})
    run_mirror_job(db)
    assert mirrors(db.estate) == before


def test_closed_primary_closes_mirror(db):
    e = next(d for d in db.estate.all_docs() if d["label"] == "runs_on" and d["src"] == "si:example:app1")
    db.estate.patch_item(e["id"], e["pk"], [{"op": "set", "path": "/valid_to", "value": "2026-10-01"}])
    run_mirror_job(db)
    m = next(d for d in db.estate.all_docs() if d.get("mirror_of") == e["id"])
    assert m["valid_to"] == "2026-10-01"


def test_vertex_rename_refreshes_copied_fields(db):
    v = db.estate.read_item("ci:example:db01", "ci:example:db01")
    db.estate.upsert_item({**{k: x for k, x in v.items() if not k.startswith("_")}, "name": "db01 renamed"})
    run_mirror_job(db)
    e = next(d for d in db.estate.all_docs() if d["label"] == "runs_on" and d["src"] == "si:example:app1")
    assert e["dst_name"] == "db01 renamed"


def test_mirror_for_ignores_derived():
    assert mirror_for({"doc_type": "edge", "derived": True, "label": "impacts"}) is None


def test_sync_closes_facts_and_detects_conflicts(db):
    ad = ExampleFileAdapter(EX / "estate-example.json")
    recs = list(ad.records())
    app1 = next(r for r in recs if r.vertex["id"] == "si:example:app1")
    dropped = [e for e in app1.out_edges if e["label"] == "exposed_via"]

    class One:
        sor, identity = ad.sor, ad.identity

        def records(self):
            yield Record(app1.vertex, [e for e in app1.out_edges if e["label"] != "exposed_via"])
    s = sync(db.estate, One(), now="2026-10-30T00:00:00Z")
    assert s["closed"] == 1
    assert db.estate.read_item(dropped[0]["id"], app1.vertex["pk"])["valid_to"] == "2026-10-30T00:00:00Z"
    assert sync(db.estate, One(), dry_run=True)["vertices"] == 1


def test_confidence_bands():
    trust = {"cloud": SourceTrustRule("cloud", 0.95, 1), "cmdb": SourceTrustRule("cmdb", 0.8, 30, ("disc",)),
             "disc": SourceTrustRule("disc", 0.8, 7)}
    now = "2026-10-29T00:00:00Z"
    two = score(Evidence([Sighting("cloud", now), Sighting("disc", now)], "strong_key"), trust, now)
    assert two["confidence_band"] == "high" and two["corroboration"] == 2
    one = score(Evidence([Sighting("cloud", now)], "strong_key"), trust, now)
    assert one["confidence_band"] == "medium" and "single_source" in one["confidence_reasons"]
    owner = score(Evidence([Sighting("cloud", now)], "strong_key", owner_verified_at="2026-09-01T00:00:00Z"), trust, now)
    assert owner["confidence_band"] == "high"
    fed = score(Evidence([Sighting("cmdb", now), Sighting("disc", now)], "strong_key"), trust, now)
    assert fed["corroboration"] == 1                         # cmdb is fed by discovery: counts once
    stale = score(Evidence([Sighting("disc", "2026-09-01T00:00:00Z")], "weak"), trust, now)
    assert stale["confidence_band"] == "unverified" and any(r.startswith("stale_") for r in stale["confidence_reasons"])
    conflict = score(Evidence([Sighting("cloud", now), Sighting("disc", now)], "strong_key", ["owner"]), trust, now)
    assert "owner_conflict" in conflict["confidence_reasons"] and conflict["confidence"] < two["confidence"]


def test_coverage_job_writes_unknown_explicitly():
    item = {"id": "ci:x", "pk": "ci:x", "label": "Compute"}
    exps = [{"expect_label": "Compute", "signal": "endpoint", "candidate_tools": ["tool:example:edr"]},
            {"expect_label": "Compute", "signal": "identity_auth", "candidate_tools": ["tool:example:idp"]}]
    ev = lambda it, sig, tool: {"status": "covered", "reason": "seen_recently"} if sig == "endpoint" else None  # noqa: E731
    edges, patch = evaluate(item, exps, ev, now="2026-10-29T00:00:00Z", tool_pk=lambda t: "tools:x")
    assert patch["cov_endpoint"] == "covered" and patch["cov_identity_auth"] == "unknown"
    assert patch["coverage_gaps"] == ["identity_auth:not_evaluated"]
    assert all(e["derived"] and e["label"] == "telemetry_coverage" for e in edges)
