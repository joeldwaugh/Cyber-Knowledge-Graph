"""Query templates on the synthetic estate (ported from phase1/sketch/test_traverse.py, now against
the in-memory store with real SQL evaluation and mirrors built by the mirror job)."""
from atlas_kg.traverse import (Limits, atlas_detections, blast_radius, change_review, coverage_gaps, d3fend_tools,
                               exposure, framework_status, identity_reach, must_gaps, ocsf_class_fields,
                               technique_tools)

DB = "ci:example:db01"
NOW = "2026-10-29"


def ids(rows):
    return {x["id"] for x in rows}


def test_blast_radius(db):
    r = blast_radius(db.estate, DB, as_of=NOW)
    assert ids(r["impacted"]) == {"si:example:app1", "bs:example:fares", "ts:example:dns"}
    assert ids(r["possible"]) == {"si:example:app2"}
    assert "si:example:far" not in ids(r["impacted"]) | ids(r["possible"])  # hub not expanded; soft edge filtered
    assert r["hubs_not_expanded"] == ["ts:example:dns"]
    assert "bs:example:old" not in ids(r["impacted"])                        # valid time respected
    assert "items impacted" in r["summary"] and "more possible" in r["summary"]
    assert "have no endpoint telemetry coverage" in r["coverage_line"]


def test_blast_radius_valid_time(db):
    r = blast_radius(db.estate, DB, as_of="2026-01-15")
    assert "bs:example:old" in ids(r["impacted"])


def test_blast_radius_caps(db):
    assert blast_radius(db.estate, DB, as_of=NOW, limits=Limits(ru_budget=5))["stopped"] == "ru_budget"
    r = blast_radius(db.estate, DB, as_of=NOW, limits=Limits(max_fanout=1))
    assert DB in r["fanout_truncated"] and len(r["impacted"]) + len(r["possible"]) < 4
    assert blast_radius(db.estate, DB, as_of=NOW, limits=Limits(max_visits=2))["stopped"] == "max_visits"
    assert Limits(max_hops=99).clamp().max_hops == 6


def test_blast_radius_soft_and_hubs(db):
    r = blast_radius(db.estate, DB, as_of=NOW, dep_types=("hard", "soft"), limits=Limits(expand_hubs=True))
    assert "si:example:far" in ids(r["impacted"]) | ids(r["possible"])


def test_blast_radius_explain(db):
    r = blast_radius(db.estate, DB, as_of=NOW, explain=True)
    fares = next(x for x in r["impacted"] if x["id"] == "bs:example:fares")
    assert fares["path"] == [DB, "si:example:app1", "bs:example:fares"]


def test_exposure(db):
    r = exposure(db.estate, as_of=NOW)
    items = [x["item"] for x in r["rows"]]
    assert items[0] == "si:example:app2"                 # weakest first, never filtered out
    assert set(items) == {"si:example:app1", "si:example:app2"}
    app2 = r["rows"][0]
    assert app2["top_finding"] and "not_in_cmdb" in app2["ep_why"]
    assert app2["ep"]["address"] == "203.0.113.9"
    assert r["needs_correlation"] == ["si:example:app2"]


def test_change_review(db):
    r = change_review(db.estate, "chg:example:CHG1", as_of=NOW)
    c = r["cis"][0]
    assert c["hard_downstream"] == 4
    assert c["business_services"] == ["bs:example:fares"]
    assert c["controls"] == ["nist80053@5.2.0:cm-4"] and c["monitoring"] == ["tool:example:edr"]
    assert c["overlapping_changes"] == ["chg:example:CHG2"]
    assert c["privileged_access"] == [{"principal": "grp:example:admins", "assignment_type": "eligible"}]
    assert r["advisory_only"] is True


def test_identity_reach(db):
    r = identity_reach(db.estate, "user:example:alice", as_of=NOW)
    assert r["groups"] == ["grp:example:admins"]
    assert [s["scope"] for s in r["scopes"]] == [DB]
    assert "si:example:app1" in r["scopes"][0]["downstream"]
    assert "1 via PIM-eligible" in r["summary"]
    # non-privileged assignment is left out by default
    assert identity_reach(db.estate, "sp:example:etl", as_of=NOW)["scopes"] == []


def test_coverage_gaps(db):
    r = coverage_gaps(db.estate, now=NOW)
    got = {x["id"]: x for x in r["items"]}
    assert "ci:example:db01" not in got                     # covered
    assert got["user:example:alice"]["why"] == ["no_connector"]
    assert got["sp:example:etl"]["status"] == "unknown"
    assert "not covered" in r["title"]


def test_framework_templates(conts):
    t = technique_tools(conts, "T1059.001")
    assert [x["tool"] for x in t["tools"]] == ["edr.query"]          # retired card filtered out
    assert t["tools"][0]["gateway_tool_ref"] == "gateway:example.edr.query"
    f = ocsf_class_fields(conts, 6003)["fields"]
    assert f[0]["field"] == "cosai-rfc@0.6:field:F12" and f[0]["coverage"] == "partial"
    d = d3fend_tools(conts, "D3-NTA")["tools"]
    assert [(x["tool"], x["how"]) for x in d] == [("tool:example:ndr", "direct"), ("tool:example:fw", "via_artifact")]
    a = atlas_detections(conts, "AML.T0051")
    assert a["patterns"] == ["cosai-rfc@0.6:pattern:P3"] and a["fields"] == ["cosai-rfc@0.6:field:F12"]
    m = must_gaps(conts)["gaps"]
    assert m[0]["asks"] == ["xw:cosai-xm@0.6:ask:ocsf-1"]
    s = framework_status(conts, "attack-ent")
    assert s["current"] == "v20.0" and s["shelves"]["attack-ent@v20.0"] == {"missing": True}
