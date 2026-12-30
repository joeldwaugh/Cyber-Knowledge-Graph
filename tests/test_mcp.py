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
    import base64
    import time
    import uuid

    import rfc8785
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from atlas_kg import SCHEMA_VERSION
    from atlas_kg.audit_ref import arguments_sha256, key_id_for, payload_for, write_arguments
    from atlas_kg.shelf import stage

    owner, build = "owner@example.org", "build@example.org"
    workflow_id = "0123456789abcdef0123456789abcdef"
    private = Ed25519PrivateKey.generate()
    pub_pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    kid = key_id_for(pub_pem)

    def signed_ref(approver, change_set_id):
        arguments = write_arguments(action="promote", workflow_id=workflow_id, approver_identity=approver,
                                    change_set_id=change_set_id)
        issued = int(time.time())
        ref = {"audit_id": "aud-" + uuid.uuid4().hex, "gen_ai.run.id": workflow_id, "decision": "allow",
               "rule_id": "graph.promote", "approver": approver, "action": "promote",
               "arguments_sha256": arguments_sha256(arguments), "issued_at": issued, "expires_at": issued + 300,
               "issuer": "wardthread-gateway", "key_id": kid}
        ref["signature"] = base64.b64encode(private.sign(rfc8785.dumps(payload_for(ref)))).decode()
        return ref

    seed_policy(db.frameworks, approvers=[owner])
    doc = {"id": "atlas@v2099.01:AML.T0001", "pk": "atlas@v2099.01", "doc_type": "vertex", "label": "AtlasTechnique",
           "schema_version": SCHEMA_VERSION, "tier": "T0", "key": "AML.T0001", "confidence": 1.0, "confidence_band": "high"}
    cs = stage(db.frameworks, framework="atlas", version="v2099.01", docs=[doc], staged_by=build)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={kid: pub_pem})
    assert set(_names(srv)) == {"list_staged", "promote", "rollback"}
    assert _call(srv, "list_staged", {})["staged"][0]["id"] == cs["id"]
    assert "refused" in _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": owner,
                                               "gateway_audit_ref": "", "workflow_id": workflow_id})
    r = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": build,
                               "gateway_audit_ref": signed_ref(build, cs["id"]), "workflow_id": workflow_id})
    assert "separation of duties" in r["refused"]
    ok = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": owner,
                                "gateway_audit_ref": signed_ref(owner, cs["id"]), "workflow_id": workflow_id})
    assert ok["current"] == "v2099.01"
