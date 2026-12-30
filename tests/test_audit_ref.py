"""Admin MCP verification of signed gateway_audit_ref objects (G9 / OI-03)."""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
import uuid

import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from atlas_kg import SCHEMA_VERSION, admin_mcp
from atlas_kg.audit_ref import arguments_sha256, key_id_for, payload_for, write_arguments
from atlas_kg.promote import seed_policy
from atlas_kg.shelf import stage

OWNER = "owner@example.org"
BUILD = "build@example.org"
WORKFLOW = "0123456789abcdef0123456789abcdef"


def _call(srv, name, args):
    r = asyncio.run(srv.call_tool(name, args))
    if getattr(r, "structuredContent", None) is not None:
        sc = r.structuredContent
        return sc.get("result", sc) if isinstance(sc, dict) else sc
    return json.loads(r.content[0].text)


@pytest.fixture()
def gateway_keys():
    """Test-only Ed25519 keypair, generated per test. Never a production secret."""
    private = Ed25519PrivateKey.generate()
    priv_pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub_pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return {"private": private, "private_pem": priv_pem, "public_pem": pub_pem, "key_id": key_id_for(pub_pem)}


def _issue(keys, *, workflow_id=WORKFLOW, approver=OWNER, arguments=None, decision="allow",
           ttl=300, now=None, tamper=False):
    issued = int(now if now is not None else time.time())
    ref = {
        "schema": "https://example.invalid/schemas/audit-ref.schema.json",
        "audit_id": "aud-" + uuid.uuid4().hex,
        "gen_ai.run.id": workflow_id,
        "decision": decision,
        "rule_id": "graph.promote",
        "approver": approver,
        "action": (arguments or {}).get("action", "promote"),
        "arguments_sha256": arguments_sha256(arguments if arguments is not None else {}),
        "issued_at": issued,
        "expires_at": issued + ttl,
        "issuer": "wardthread-gateway",
        "key_id": keys["key_id"],
    }
    sig = keys["private"].sign(rfc8785.dumps(payload_for(ref)))
    ref["signature"] = base64.b64encode(sig).decode()
    if tamper:
        raw = bytearray(base64.b64decode(ref["signature"]))
        raw[0] ^= 0xFF
        ref["signature"] = base64.b64encode(bytes(raw)).decode()
    return ref


def _stage(db):
    seed_policy(db.frameworks, approvers=[OWNER])
    doc = {"id": "atlas@v2099.01:AML.T0001", "pk": "atlas@v2099.01", "doc_type": "vertex", "label": "AtlasTechnique",
           "schema_version": SCHEMA_VERSION, "tier": "T0", "key": "AML.T0001", "confidence": 1.0, "confidence_band": "high"}
    return stage(db.frameworks, framework="atlas", version="v2099.01", docs=[doc], staged_by=BUILD)


def _promote_args(cs_id, *, workflow_id=WORKFLOW, approver=OWNER):
    return write_arguments(action="promote", workflow_id=workflow_id, approver_identity=approver, change_set_id=cs_id)


def _capture_audit():
    records = []

    class H(logging.Handler):
        def emit(self, record):
            records.append(json.loads(record.getMessage()))

    handler = H()
    admin_mcp._setup_audit()
    admin_mcp.log.addHandler(handler)
    return records, handler


def test_valid_signed_ref_is_accepted(db, gateway_keys):
    cs = _stage(db)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={gateway_keys["key_id"]: gateway_keys["public_pem"]})
    args = _promote_args(cs["id"])
    ref = _issue(gateway_keys, arguments=args)
    events, handler = _capture_audit()
    try:
        ok = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": OWNER,
                                    "gateway_audit_ref": ref, "workflow_id": WORKFLOW})
    finally:
        admin_mcp.log.removeHandler(handler)
    assert ok["current"] == "v2099.01"
    assert any(e.get("event") == "admin_write_verified" for e in events)


def test_tampered_signature_is_denied(db, gateway_keys):
    cs = _stage(db)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={gateway_keys["key_id"]: gateway_keys["public_pem"]})
    ref = _issue(gateway_keys, arguments=_promote_args(cs["id"]), tamper=True)
    events, handler = _capture_audit()
    try:
        r = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": OWNER,
                                   "gateway_audit_ref": ref, "workflow_id": WORKFLOW})
    finally:
        admin_mcp.log.removeHandler(handler)
    assert "signature" in r["refused"]
    assert db.frameworks.read_item(cs["id"], "registry")["cs_state"] == "staged"
    assert any(e.get("event") == "admin_write_denied" and "signature" in e.get("reason", "") for e in events)


def test_wrong_workflow_id_is_denied(db, gateway_keys):
    cs = _stage(db)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={gateway_keys["key_id"]: gateway_keys["public_pem"]})
    other = "ffffffffffffffffffffffffffffffff"
    ref = _issue(gateway_keys, workflow_id=other, arguments=_promote_args(cs["id"], workflow_id=other))
    r = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": OWNER,
                               "gateway_audit_ref": ref, "workflow_id": WORKFLOW})
    assert "workflow ID mismatch" in r["refused"]
    assert db.frameworks.read_item(cs["id"], "registry")["cs_state"] == "staged"


def test_expired_ref_is_denied(db, gateway_keys):
    cs = _stage(db)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={gateway_keys["key_id"]: gateway_keys["public_pem"]})
    ref = _issue(gateway_keys, arguments=_promote_args(cs["id"]), ttl=1, now=int(time.time()) - 10)
    r = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": OWNER,
                               "gateway_audit_ref": ref, "workflow_id": WORKFLOW})
    assert "expired" in r["refused"]
    assert db.frameworks.read_item(cs["id"], "registry")["cs_state"] == "staged"


def test_approver_mismatch_is_denied(db, gateway_keys):
    cs = _stage(db)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={gateway_keys["key_id"]: gateway_keys["public_pem"]})
    ref = _issue(gateway_keys, approver="delegate@example.org",
                 arguments=_promote_args(cs["id"], approver="delegate@example.org"))
    r = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": OWNER,
                               "gateway_audit_ref": ref, "workflow_id": WORKFLOW})
    assert "approver mismatch" in r["refused"]
    assert db.frameworks.read_item(cs["id"], "registry")["cs_state"] == "staged"


def test_argument_hash_mismatch_is_denied(db, gateway_keys):
    cs = _stage(db)
    other = stage(db.frameworks, framework="atlas", version="v2099.02",
                  docs=[{"id": "atlas@v2099.02:AML.T0001", "pk": "atlas@v2099.02", "doc_type": "vertex",
                         "label": "AtlasTechnique", "schema_version": SCHEMA_VERSION, "tier": "T0",
                         "key": "AML.T0001", "confidence": 1.0, "confidence_band": "high"}],
                  staged_by=BUILD)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={gateway_keys["key_id"]: gateway_keys["public_pem"]})
    # Approval was bound to the first change set; the write then names a different one.
    ref = _issue(gateway_keys, arguments=_promote_args(cs["id"]))
    r = _call(srv, "promote", {"change_set_id": other["id"], "approver_identity": OWNER,
                               "gateway_audit_ref": ref, "workflow_id": WORKFLOW})
    assert "argument hash mismatch" in r["refused"]
    assert db.frameworks.read_item(cs["id"], "registry")["cs_state"] == "staged"
    assert db.frameworks.read_item(other["id"], "registry")["cs_state"] == "staged"


def test_missing_ref_is_denied(db, gateway_keys):
    cs = _stage(db)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={gateway_keys["key_id"]: gateway_keys["public_pem"]})
    events, handler = _capture_audit()
    try:
        r = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": OWNER,
                                   "gateway_audit_ref": "", "workflow_id": WORKFLOW})
    finally:
        admin_mcp.log.removeHandler(handler)
    assert "required" in r["refused"]
    assert db.frameworks.read_item(cs["id"], "registry")["cs_state"] == "staged"
    assert any(e.get("event") == "admin_write_denied" for e in events)


def test_bare_string_ref_is_denied(db, gateway_keys):
    cs = _stage(db)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={gateway_keys["key_id"]: gateway_keys["public_pem"]})
    r = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": OWNER,
                               "gateway_audit_ref": "gateway:audit:1", "workflow_id": WORKFLOW})
    assert "signed object" in r["refused"]


def test_missing_keys_fail_closed(db, gateway_keys):
    cs = _stage(db)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={})
    ref = _issue(gateway_keys, arguments=_promote_args(cs["id"]))
    r = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": OWNER,
                               "gateway_audit_ref": ref, "workflow_id": WORKFLOW})
    assert "no gateway public keys" in r["refused"]


def test_rollback_requires_verified_ref(db, gateway_keys):
    cs = _stage(db)
    srv = admin_mcp.build_server(db.frameworks, audit_keys={gateway_keys["key_id"]: gateway_keys["public_pem"]})
    args = _promote_args(cs["id"])
    ok = _call(srv, "promote", {"change_set_id": cs["id"], "approver_identity": OWNER,
                                "gateway_audit_ref": _issue(gateway_keys, arguments=args),
                                "workflow_id": WORKFLOW})
    assert ok["current"] == "v2099.01"
    missing = _call(srv, "rollback", {"framework": "atlas", "requested_by": BUILD, "approver_identity": OWNER,
                                      "gateway_audit_ref": "", "workflow_id": WORKFLOW})
    assert "required" in missing["refused"]
    rb_args = write_arguments(action="rollback", workflow_id=WORKFLOW, approver_identity=OWNER,
                              framework="atlas", requested_by=BUILD)
    # First promotion left no previous version, so a verified rollback still refuses for that reason.
    verified = _call(srv, "rollback", {"framework": "atlas", "requested_by": BUILD, "approver_identity": OWNER,
                                       "gateway_audit_ref": _issue(gateway_keys, arguments=rb_args),
                                       "workflow_id": WORKFLOW})
    assert "nothing to roll back" in verified["refused"]
