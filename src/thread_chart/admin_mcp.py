"""Admin MCP server: promote and roll back framework versions. Nothing else.

It is reachable only through the MCP gateway, and every call needs a gateway approval card (the build owner, or the named
delegate, approves). The code enforces separation of duties itself (the approver can't be the person
who staged or requested the change), checks the ApprovalPolicy and Role documents (fails closed),
checks the shelf manifest hash, and swaps the pointer in one transactional batch with an ETag check.

Before any promote or rollback, the server verifies the signed `gateway_audit_ref` issued by the
gateway: Ed25519 signature, workflow ID, approver, expiry, decision, and argument hash. A missing
or invalid reference denies the write and records an audit event. Keys are loaded from config.

Env: ATLAS_COSMOS_ENDPOINT, ATLAS_COSMOS_DATABASE; managed identity with the frameworks
"promote" role only (no estate or tools access). Gateway public keys:
ATLAS_GATEWAY_AUDIT_KEYS_FILE or ATLAS_GATEWAY_PUBLIC_KEY_PATH.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from typing import Any, Mapping

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from . import LOADER_VERSION
from .audit_ref import AuditRefError, verify_audit_ref, write_arguments
from .promote import PromotionRefused, promote_change_set, rollback

WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False)
READ = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)

log = logging.getLogger("atlas.audit")


def _setup_audit() -> None:
    if log.handlers:
        return
    path = os.environ.get("ATLAS_AUDIT_LOG")
    h = logging.FileHandler(path) if path else logging.StreamHandler(sys.stderr)   # never stdout (stdio transport)
    h.setFormatter(logging.Formatter("%(message)s"))
    log.addHandler(h)
    log.setLevel(logging.INFO)
    log.propagate = False


def _audit(event: dict) -> None:
    _setup_audit()
    log.info(json.dumps(event, sort_keys=True, default=str))


def _refuse(tool: str, reason: str, **ctx: Any) -> dict:
    _audit({"event": "admin_write_denied", "tool": tool, "reason": reason, **ctx})
    return {"refused": reason}


def _verify_write(*, tool: str, workflow_id: str, approver_identity: str, gateway_audit_ref: Any,
                  arguments: dict, keys: Mapping[str, str | bytes] | None) -> dict:
    verified = verify_audit_ref(
        gateway_audit_ref,
        expected_workflow_id=workflow_id,
        expected_approver=approver_identity,
        expected_arguments=arguments,
        keys=keys,
    )
    _audit({"event": "admin_write_verified", "tool": tool, "audit_id": verified["audit_id"],
            "workflow_id": verified["workflow_id"], "approver": verified["approver"]})
    return verified


def build_server(frameworks, *, audit_keys: Mapping[str, str | bytes] | None = None) -> MCPServer:
    srv = MCPServer(name="atlas-admin", title="Chartthread framework promotion (approval required)", version=LOADER_VERSION)

    @srv.tool(name="list_staged", title="Staged change sets", annotations=READ,
              description="Change sets waiting for approval, with their diff summary and manifest hash.")
    def list_staged() -> dict:
        rows = list(frameworks.query_items(
            "SELECT c.id, c.framework, c.version, c.summary, c.staged_by, c.manifest_sha256 FROM c "
            "WHERE c.doc_type = 'change_set' AND c.cs_state = 'staged'", partition_key="registry"))
        return {"staged": rows}

    @srv.tool(name="promote", title="Promote a staged framework version", annotations=WRITE,
              description="Make a staged version current (previous keeps one rollback step). Requires a signed "
                          "gateway_audit_ref bound to this workflow, approver and write arguments.")
    def promote(change_set_id: str, approver_identity: str, gateway_audit_ref: dict | str = "",
                workflow_id: str = "") -> dict:
        arguments = write_arguments(action="promote", workflow_id=workflow_id,
                                    approver_identity=approver_identity, change_set_id=change_set_id)
        try:
            verified = _verify_write(tool="promote", workflow_id=workflow_id,
                                     approver_identity=approver_identity, gateway_audit_ref=gateway_audit_ref,
                                     arguments=arguments, keys=audit_keys)
        except AuditRefError as e:
            return _refuse("promote", str(e), workflow_id=workflow_id, approver_identity=approver_identity,
                           change_set_id=change_set_id)
        try:
            result = promote_change_set(frameworks, change_set_id, approver_identity=approver_identity,
                                        gateway_audit_ref=verified["audit_id"])
        except PromotionRefused as e:
            return _refuse("promote", str(e), workflow_id=workflow_id, approver_identity=approver_identity,
                           change_set_id=change_set_id, audit_id=verified["audit_id"])
        _audit({"event": "admin_write", "tool": "promote", "audit_id": verified["audit_id"],
                "workflow_id": workflow_id, "change_set_id": change_set_id, "result": result})
        return result

    @srv.tool(name="rollback", title="Roll a framework back one version", annotations=WRITE,
              description="Swap current and previous back. Requires a signed gateway_audit_ref bound to this "
                          "workflow, approver and write arguments; approver and requester must differ.")
    def rollback_tool(framework: str, requested_by: str, approver_identity: str,
                      gateway_audit_ref: dict | str = "", workflow_id: str = "") -> dict:
        arguments = write_arguments(action="rollback", workflow_id=workflow_id,
                                    approver_identity=approver_identity, framework=framework,
                                    requested_by=requested_by)
        try:
            verified = _verify_write(tool="rollback", workflow_id=workflow_id,
                                     approver_identity=approver_identity, gateway_audit_ref=gateway_audit_ref,
                                     arguments=arguments, keys=audit_keys)
        except AuditRefError as e:
            return _refuse("rollback", str(e), workflow_id=workflow_id, approver_identity=approver_identity,
                           framework=framework)
        try:
            result = rollback(frameworks, framework, approver_identity=approver_identity, requested_by=requested_by,
                              gateway_audit_ref=verified["audit_id"])
        except PromotionRefused as e:
            return _refuse("rollback", str(e), workflow_id=workflow_id, approver_identity=approver_identity,
                           framework=framework, audit_id=verified["audit_id"])
        _audit({"event": "admin_write", "tool": "rollback", "audit_id": verified["audit_id"],
                "workflow_id": workflow_id, "framework": framework, "result": result})
        return result

    return srv


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="atlas-admin-mcp")
    ap.add_argument("--transport", default="stdio", choices=["stdio", "streamable-http"])
    a = ap.parse_args(argv)
    from .store import connect
    build_server(connect(estate=False).frameworks).run(transport=a.transport)
    return 0


if __name__ == "__main__":
    sys.exit(main())
