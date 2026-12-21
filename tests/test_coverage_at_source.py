"""SIEM augmentation: coverage status queryable_at_source (DESIGN 0.1, 2.12)."""
import json
import pathlib

from atlas_kg.schema_rules import validate_doc
from atlas_kg.templates.coverage_job import evaluate
from atlas_kg.traverse import blast_radius, coverage_gaps, exposure

ROOT = pathlib.Path(__file__).resolve().parents[1]
NOW = "2026-10-29"


def test_schema_accepts_queryable_at_source():
    js = json.loads((ROOT / "generated" / "atlas-schema.json").read_text())
    assert "queryable_at_source" in js["$defs"]["CoverageStatus"]["enum"]
    docs = json.loads((ROOT / "examples" / "synthetic" / "estate-example.json").read_text())["documents"]
    bob = next(d for d in docs if d["id"] == "user:example:bob")
    assert bob["cov_identity_auth"] == "queryable_at_source" and bob["coverage_at_source"] == ["identity_auth"]
    for d in docs:
        validate_doc(d)


def test_coverage_job_keeps_at_source_out_of_gaps():
    item = {"id": "ci:x", "pk": "ci:x", "label": "Compute"}
    exps = [{"expect_label": "Compute", "signal": "endpoint", "candidate_tools": ["tool:siem", "tool:lake"]},
            {"expect_label": "Compute", "signal": "network", "candidate_tools": ["tool:lake"]},
            {"expect_label": "Compute", "signal": "detection", "candidate_tools": ["tool:none"]}]
    ev = {("endpoint", "tool:siem"): {"status": "not_covered", "reason": "not_onboarded"},
          ("endpoint", "tool:lake"): {"status": "queryable_at_source", "reason": "out_of_scope"},
          ("network", "tool:lake"): {"status": "queryable_at_source", "reason": "out_of_scope"},
          ("detection", "tool:none"): {"status": "not_covered", "reason": "not_onboarded"}}
    edges, patch = evaluate(item, exps, lambda it, s, t: ev.get((s, t)), now=NOW, tool_pk=lambda t: "tools:x")
    assert patch["cov_endpoint"] == "queryable_at_source"      # better than not_covered
    assert patch["cov_network"] == "queryable_at_source"
    assert patch["coverage_at_source"] == ["endpoint", "network"]
    assert patch["coverage_gaps"] == ["detection:not_onboarded"]
    assert len(edges) == 4
    for e in edges:
        validate_doc(e)


def test_coverage_job_covered_beats_at_source():
    item = {"id": "ci:x", "pk": "ci:x", "label": "Compute"}
    exps = [{"expect_label": "Compute", "signal": "endpoint", "candidate_tools": ["a", "b"]}]
    ev = {"a": {"status": "queryable_at_source"}, "b": {"status": "covered"}}
    _, patch = evaluate(item, exps, lambda it, s, t: ev[t], now=NOW, tool_pk=lambda t: "tools:x")
    assert patch["cov_endpoint"] == "covered"
    assert patch["coverage_gaps"] == [] and patch["coverage_at_source"] == []


def test_coverage_gaps_lists_at_source_separately(db):
    r = coverage_gaps(db.estate, now=NOW)
    gaps = {x["id"] for x in r["items"]}
    assert "user:example:bob" not in gaps
    assert "user:example:alice" in gaps
    assert [x["id"] for x in r["queryable_at_source"]] == ["user:example:bob"]
    assert "Not a blind spot" in r["queryable_at_source_note"]


def test_blast_radius_coverage_line_separates_at_source(db):
    db.estate.upsert_item({**db.estate.read_item(item="si:example:app1", partition_key="si:example:app1"),
                           "cov_endpoint": "queryable_at_source"})
    line = blast_radius(db.estate, "ci:example:db01", as_of=NOW)["coverage_line"]
    assert "queryable at source (not a blind spot)" in line


def test_exposure_at_source_is_not_a_blind_spot(db):
    db.estate.upsert_item({**db.estate.read_item(item="si:example:app1", partition_key="si:example:app1"),
                           "cov_endpoint": "queryable_at_source"})
    rows = {r["item"]: r for r in exposure(db.estate, as_of=NOW)["rows"]}
    assert "endpoint" not in rows["si:example:app1"]["blind_spots"]
    assert rows["si:example:app1"]["queryable_at_source"] == ["endpoint"]
    assert "endpoint" in rows["si:example:app2"]["blind_spots"]
