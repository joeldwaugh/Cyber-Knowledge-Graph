"""MCP servers: tool list, read-only annotations, estate gating, audit snapshot ids, admin refusals."""
import asyncio
import json
import logging

from atlas_kg import admin_mcp, mcp_server
from atlas_kg.promote import seed_policy
from atlas_kg.store import Containers


def _call(srv, name, args):
    r = asyncio.run(srv.call_tool(name, args))
    if getattr(r, "structuredContent", None) is not None:
        sc = r.structuredContent
        return sc.get("result", sc) if isinstance(sc, dict) else sc
    return json.loads(r.content[0].text)


def _names(srv):
    return {t.name: t for t in asyncio.run(srv.list_tools())}


def test_graph_server_tools_and_audit(db, conts, caplog):
    srv = mcp_server.build_server(conts)
    tools = _names(srv)
    assert {"blast_radius", "exposure", "change_review", "identity_reach", "technique_tools"} <= set(tools)
    assert all(t.annotations.read_only_hint for t in tools.values())
    assert not any("query" == n or "sql" in n for n in tools)          # no free-form query tool
    mcp_server.log.propagate = True
    with caplog.at_level(logging.INFO, logger="atlas.audit"):
        out = _call(srv, "blast_radius", {"asset_id": "ci:example:db01", "as_of": "2026-10-29", "max_hops": 99})
    assert {x["id"] for x in out["impacted"]} >= {"si:example:app1"} and out["snapshot_id"]
    rec = json.loads(caplog.records[-1].getMessage())
    assert rec["tool"] == "blast_radius" and rec["snapshot_id"] == out["snapshot_id"]
    t = _call(srv, "technique_tools", {"technique": "T1059.001"})
    assert t["snapshot"]["attack-ent"] == "v20.0"
    mcp_server.log.propagate = False


def test_estate_tools_hidden_without_estate_role(db):
    srv = mcp_server.build_server(Containers(frameworks=db.frameworks, tools=db.tools, estate=None))
    names = set(_names(srv))
    assert "blast_radius" not in names and "technique_tools" in names


def test_admin_server_refuses_without_card_and_on_sod(db):
    from atlas_kg import SCHEMA_VERSION
    from atlas_kg.shelf import stage
    seed_policy(db.frameworks, approvers=["owner@example.org"])
    doc = {"id": "atlas@v2099.01:AML.T0001", "pk": "atlas@v2099.01", "doc_type": "vertex", "label": "AtlasTechnique",
           "schema_version": SCHEMA_VERSION, "tier": "T0", "key": "AML.T0001", "confidence": 1.0, "confidence_band": "high"}
    cs = stage(db.frameworks, framework="atlas", version="v2099.01", docs=[doc], staged_by="build@example.org")
    srv = admin_mcp.build_server(db.frameworks)
    assert set(_names(srv)) == {"list_staged", "promote", "rollback"}
    assert _call(srv, "list_staged", {})["staged"][0]["id"] == cs["id"]
    assert "refused" in _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": "owner@example.org",
                                               "gateway_audit_ref": ""})
    r = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": "build@example.org",
                               "gateway_audit_ref": "gateway:audit:1"})
    assert "separation of duties" in r["refused"]
    ok = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": "owner@example.org",
                                "gateway_audit_ref": "gateway:audit:2"})
    assert ok["current"] == "v2099.01"
