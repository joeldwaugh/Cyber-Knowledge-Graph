"""Promotion and rollback (DESIGN 2.5, 2.6). Exposed only by the admin MCP server, behind a gateway
"always ask" approval card. The read-only graph MCP server has no write path.

Promote = two steps:
 1. In the shelf partition: set _shelf.locked = true, refused unless the manifest hash equals the
    approved one (conditional patch).
 2. In the `registry` partition, ONE transactional batch: replace the pointer fw:<framework> with an
    ETag check (or create it, first time), set version statuses, create the Approval, set the
    ChangeSet to promoted. All or nothing. If step 2 fails after step 1, the shelf is locked but not
    current, which is harmless: retry step 2.
Separation of duties is checked before the batch is built: the approver may not be the stager
or requester, must hold the role the ApprovalPolicy requires, and the policy must exist (fail closed).
"""
from __future__ import annotations

import re

from azure.cosmos.exceptions import CosmosBatchOperationError, CosmosResourceNotFoundError

from . import SCHEMA_VERSION
from .ids import manifest_sha256, now_iso
from .schema_rules import validate_doc
from .shelf import REG_CONF

_HEX = re.compile(r"^[0-9a-f]{64}$")


class PromotionRefused(Exception):
    pass


def _norm(x: str | None) -> str:
    return (x or "").strip().lower()


def check_separation(frameworks, cs: dict, approver_identity: str, approver_role: str) -> dict:
    if not approver_identity:
        raise PromotionRefused("approver identity is required")
    if _norm(approver_identity) in {_norm(cs.get("staged_by")), _norm(cs.get("requested_by"))}:
        raise PromotionRefused("separation of duties: the approver staged or requested this change (AC-5)")
    try:
        pol = frameworks.read_item(item=f"policy:{cs['change_class']}", partition_key="registry")
    except CosmosResourceNotFoundError:
        raise PromotionRefused(f"no ApprovalPolicy for {cs['change_class']}; refusing (fail closed)") from None
    if pol.get("required_role") != approver_role:
        raise PromotionRefused(f"policy requires role {pol.get('required_role')}, approver presented {approver_role}")
    try:
        role = frameworks.read_item(item=f"role:{approver_role}", partition_key="registry")
    except CosmosResourceNotFoundError:
        raise PromotionRefused(f"role {approver_role} is not defined") from None
    if _norm(approver_identity) not in {_norm(h) for h in role.get("holders") or []}:
        raise PromotionRefused(f"{approver_identity} does not hold role {approver_role}")
    if int(pol.get("min_approvers", 1)) > 1:
        raise PromotionRefused("policy needs more than one approver; multi-approval is not implemented yet")
    return pol


def shelf_manifest(frameworks, shelf: str) -> str:
    docs = list(frameworks.query_items("SELECT * FROM c WHERE (c.doc_type = 'vertex' OR c.doc_type = 'edge')",
                                       partition_key=shelf))
    return manifest_sha256(docs)


def _approval(cs: dict, decision: str, approver_identity: str, approver_role: str, gateway_audit_ref: str | None,
              now: str, framework: str, version: str, requested_by: str | None = None) -> dict:
    d = {"id": f"ap:{framework}@{version}:{decision}:{now}", "pk": "registry", "doc_type": "approval",
         "label": "Approval", "schema_version": SCHEMA_VERSION, "change_set": cs.get("id"), "framework": framework,
         "version": version, "decision": decision, "approver_identity": approver_identity,
         "approver_role": approver_role, "staged_by": cs.get("staged_by"),
         "requested_by": requested_by or cs.get("requested_by"), "gateway_audit_ref": gateway_audit_ref,
         "approved_at": now, "manifest_sha256": cs.get("manifest_sha256")}
    d = {k: v for k, v in d.items() if v is not None}
    validate_doc(d)
    return d


def promote_change_set(frameworks, change_set_id: str, *, approver_identity: str,
                       approver_role: str = "graph-approver", gateway_audit_ref: str | None = None,
                       verify_manifest: bool = True, now: str | None = None) -> dict:
    now = now or now_iso()
    try:
        cs = frameworks.read_item(item=change_set_id, partition_key="registry")
    except CosmosResourceNotFoundError:
        raise PromotionRefused(f"change set {change_set_id} not found") from None
    if cs.get("cs_state") != "staged":
        raise PromotionRefused(f"change set is {cs.get('cs_state')}, not staged")
    check_separation(frameworks, cs, approver_identity, approver_role)
    framework, version, shelf = cs["framework"], cs["version"], cs["target_shelf"]
    want = cs["manifest_sha256"]
    if not _HEX.match(want or ""):
        raise PromotionRefused("change set has no valid manifest hash")
    if verify_manifest:
        got = shelf_manifest(frameworks, shelf)
        if got != want:
            raise PromotionRefused(f"shelf content changed since staging (manifest {got[:12]} != {want[:12]})")

    # step 1: lock the shelf, only if its manifest is the approved one
    try:
        frameworks.patch_item("_shelf", shelf, [{"op": "set", "path": "/locked", "value": True}],
                              filter_predicate=f"FROM c WHERE c.manifest_sha256 = '{want}'")
    except Exception as e:  # noqa: BLE001
        raise PromotionRefused(f"could not lock shelf {shelf}: {e}") from e

    # step 2: one batch in the registry partition
    try:
        ptr = frameworks.read_item(item=f"fw:{framework}", partition_key="registry")
    except CosmosResourceNotFoundError:
        ptr = None
    pinned = set((ptr or {}).get("pinned_shelves") or [])
    ops: list = []
    new_ptr = {"id": f"fw:{framework}", "pk": "registry", "doc_type": "pointer", "label": "FrameworkPointer",
               "schema_version": SCHEMA_VERSION, "framework": framework, "current": version,
               "previous": (ptr or {}).get("current"), "pinned_shelves": sorted(pinned)}
    new_ptr = {k: v for k, v in new_ptr.items() if v is not None}
    validate_doc(new_ptr)
    if ptr:
        ops.append(("replace", (ptr["id"], new_ptr), {"if_match_etag": ptr["_etag"]}))
    else:
        ops.append(("create", (new_ptr,)))
    ops.append(("patch", (f"fv:{shelf}", [{"op": "set", "path": "/status", "value": "current"}]),
                {"filter_predicate": "FROM c WHERE c.status = 'staged'"}))
    if ptr and ptr.get("current"):
        ops.append(("patch", (f"fv:{framework}@{ptr['current']}", [{"op": "set", "path": "/status", "value": "previous"}])))
    if ptr and ptr.get("previous"):
        old = f"{framework}@{ptr['previous']}"
        status = "pinned" if old in pinned else "archived"   # E1 / E2 keep pinned shelves live
        ops.append(("patch", (f"fv:{old}", [{"op": "set", "path": "/status", "value": status}])))
    ops.append(("create", (_approval(cs, "promote", approver_identity, approver_role, gateway_audit_ref, now,
                                     framework, version),)))
    ops.append(("patch", (cs["id"], [{"op": "set", "path": "/cs_state", "value": "promoted"}]),
                {"filter_predicate": "FROM c WHERE c.cs_state = 'staged'"}))
    try:
        frameworks.execute_item_batch(batch_operations=ops, partition_key="registry")
    except CosmosBatchOperationError as e:
        raise PromotionRefused(f"promotion batch refused at operation {e.error_index} "
                               f"(e.g. a parallel promotion changed the pointer); nothing in the batch was written. "
                               f"The shelf stays locked but not current; retry is safe.") from e
    return {"framework": framework, "current": version, "previous": new_ptr.get("previous"),
            "approval": ops[-2][1][0]["id"]}


def rollback(frameworks, framework: str, *, approver_identity: str, requested_by: str,
             approver_role: str = "graph-approver", gateway_audit_ref: str | None = None, now: str | None = None) -> dict:
    """Swap current and previous back (same batch shape as a promotion, plus a new Approval)."""
    now = now or now_iso()
    ptr = frameworks.read_item(item=f"fw:{framework}", partition_key="registry")
    if not ptr.get("previous"):
        raise PromotionRefused("nothing to roll back to (no previous version)")
    pseudo_cs = {"id": None, "change_class": "t0.framework.promote", "staged_by": requested_by,
                 "requested_by": requested_by}
    check_separation(frameworks, pseudo_cs, approver_identity, approver_role)
    cur, prev = ptr["current"], ptr["previous"]
    new_ptr = {**{k: v for k, v in ptr.items() if not k.startswith("_")}, "current": prev, "previous": cur}
    validate_doc(new_ptr)
    ops = [("replace", (ptr["id"], new_ptr), {"if_match_etag": ptr["_etag"]}),
           ("patch", (f"fv:{framework}@{prev}", [{"op": "set", "path": "/status", "value": "current"}])),
           ("patch", (f"fv:{framework}@{cur}", [{"op": "set", "path": "/status", "value": "previous"}])),
           ("create", (_approval(pseudo_cs, "rollback", approver_identity, approver_role, gateway_audit_ref, now,
                                 framework, prev, requested_by),))]
    try:
        frameworks.execute_item_batch(batch_operations=ops, partition_key="registry")
    except CosmosBatchOperationError as e:
        raise PromotionRefused(f"rollback batch refused at operation {e.error_index}; nothing written") from e
    return {"framework": framework, "current": prev, "previous": cur}


def seed_policy(frameworks, *, approvers: list[str], role: str = "graph-approver") -> None:
    """Phase 1 policy: every change class needs role graph-approver, separation required, one approver.
    The approver list is supplied at deploy time (the build owner, later plus a named delegate)."""
    docs = [{"id": f"role:{role}", "pk": "registry", "doc_type": "vertex", "label": "Role", "schema_version": SCHEMA_VERSION,
             "key": role, "name": role, "tier": "registry", "holders": approvers, **REG_CONF}]
    for cc in ("t0.framework.promote", "t1.org_overlay", "t2.tool_card", "t3.sync.policy", "t3.source_trust",
               "t3.coverage_expectation", "schema.change"):
        docs.append({"id": f"policy:{cc}", "pk": "registry", "doc_type": "vertex", "label": "ApprovalPolicy",
                     "schema_version": SCHEMA_VERSION, "key": cc, "name": cc, "tier": "registry", "change_class": cc,
                     "required_role": role, "min_approvers": 1, "separation_required": True, **REG_CONF})
    for d in docs:
        validate_doc(d)
        frameworks.upsert_item(d)
