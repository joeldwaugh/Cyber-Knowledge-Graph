"""Admin MCP server: promote and roll back framework versions. Nothing else.

It is reachable only through the MCP gateway, and every call needs a gateway approval card (the build owner, or the named
delegate, approves). The code enforces separation of duties itself (the approver can't be the person
who staged or requested the change), checks the ApprovalPolicy and Role documents (fails closed),
checks the shelf manifest hash, and swaps the pointer in one transactional batch with an ETag check.

The approver identity must be the identity the gateway verified for the approval card; the gateway injects
it. [Open item OI-03: verify gateway_audit_ref against the gateway's audit API before acting.]

Env: ATLAS_COSMOS_ENDPOINT, ATLAS_COSMOS_DATABASE; managed identity with the frameworks
"promote" role only (no estate or tools access).
"""
from __future__ import annotations

import argparse
import sys

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from . import LOADER_VERSION
from .promote import PromotionRefused, promote_change_set, rollback

WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False)
READ = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)


def build_server(frameworks) -> MCPServer:
    srv = MCPServer(name="atlas-admin", title="Atlas framework promotion (approval required)", version=LOADER_VERSION)

    @srv.tool(name="list_staged", title="Staged change sets", annotations=READ,
              description="Change sets waiting for approval, with their diff summary and manifest hash.")
    def list_staged() -> dict:
        rows = list(frameworks.query_items(
            "SELECT c.id, c.framework, c.version, c.summary, c.staged_by, c.manifest_sha256 FROM c "
            "WHERE c.doc_type = 'change_set' AND c.cs_state = 'staged'", partition_key="registry"))
        return {"staged": rows}

    @srv.tool(name="promote", title="Promote a staged framework version", annotations=WRITE,
              description="Make a staged version current (previous keeps one rollback step). Requires a gateway "
                          "approval card; the approver must hold graph-approver and must not have staged it.")
    def promote(change_set_id: str, approver_identity: str, gateway_audit_ref: str) -> dict:
        if not gateway_audit_ref:
            return {"refused": "a gateway approval reference is required"}
        try:
            return promote_change_set(frameworks, change_set_id, approver_identity=approver_identity,
                                      gateway_audit_ref=gateway_audit_ref)
        except PromotionRefused as e:
            return {"refused": str(e)}

    @srv.tool(name="rollback", title="Roll a framework back one version", annotations=WRITE,
              description="Swap current and previous back. Requires a gateway approval card; approver and requester "
                          "must be different people.")
    def rollback_tool(framework: str, requested_by: str, approver_identity: str, gateway_audit_ref: str) -> dict:
        if not gateway_audit_ref:
            return {"refused": "a gateway approval reference is required"}
        try:
            return rollback(frameworks, framework, approver_identity=approver_identity, requested_by=requested_by,
                            gateway_audit_ref=gateway_audit_ref)
        except PromotionRefused as e:
            return {"refused": str(e)}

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
