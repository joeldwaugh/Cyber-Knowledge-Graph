"""Mirror (derived) edges, generated from the LinkML edge rules (DESIGN 2.10, 3.9).

Primary edge -> mirror:
  reverse  mirror stored in the target's partition, pointing target -> source
           (depends_on -> impacts, in_zone -> zone_contains, exposed_via -> exposes, ...)
  forward  mirror stored with the source, same direction (serves / realizes -> impacts)
  scope    target taken from props.scope_id (assigned_role -> privileged_on, privileged roles only)
Cross-container mirrors (tool_detects -> detected_by) are filed under the framework item's id in
the `tools` container, so "technique -> tools" is a single-partition query that never touches a
locked T0 shelf.

Mirrors are rebuildable at any time (rebuild_all), carry derived = true and mirror_of, and are
ignored by loaders and lock checks. Facts are closed (valid_to), never hard-deleted, so the
change feed's latest-version mode is enough.
"""
from __future__ import annotations

from typing import Callable, Iterable

from azure.cosmos.exceptions import CosmosResourceNotFoundError

from .ids import edge_id
from .schema_rules import edge_rules

COPY_FIELDS = ("label", "name", "is_hub")


def _when(rule_when: str | None, edge: dict) -> bool:
    if not rule_when:
        return True
    if rule_when == "props.is_privileged == true":
        return bool((edge.get("props") or {}).get("is_privileged"))
    raise ValueError(f"unknown mirror condition {rule_when}")


def mirror_for(edge: dict, src_vertex: dict | None = None) -> tuple[str, dict] | None:
    """Return (container, mirror_doc) for a primary edge, or None if it has no mirror."""
    if edge.get("doc_type") != "edge" or edge.get("derived"):
        return None
    r = edge_rules().get(edge["label"])
    if not r or not r.mirror or not _when(r.mirror_when, edge):
        return None
    sv = src_vertex or {}
    props = dict(edge.get("props") or {})
    if r.mirror_dir == "reverse":
        m_src = edge["dst"]
        m_src_pk = edge["dst"] if (edge.get("dst_container") and r.mirror_container != edge.get("dst_container")) \
            else edge["dst_pk"]
        m_dst, m_dst_pk = edge["src"], edge["src_pk"]
    elif r.mirror_dir == "forward":
        m_src, m_src_pk, m_dst, m_dst_pk = edge["src"], edge["src_pk"], edge["dst"], edge["dst_pk"]
    elif r.mirror_dir == "scope":
        scope = props.get("scope_id")
        if not scope:
            return None
        m_src, m_src_pk, m_dst, m_dst_pk = scope, scope, edge["src"], edge["src_pk"]
        props = {k: props[k] for k in ("assignment_type", "is_privileged", "start", "end") if k in props}
        props["via_kind"] = (edge.get("props") or {}).get("via_kind", "direct")
    else:
        raise ValueError(f"unknown mirror direction {r.mirror_dir}")
    m = {
        "id": edge_id(r.mirror, m_src, f"{m_dst}|{edge['label']}", edge["valid_from"]),
        "pk": m_src_pk, "doc_type": "edge", "label": r.mirror, "schema_version": edge["schema_version"],
        "src": m_src, "src_pk": m_src_pk, "dst": m_dst, "dst_pk": m_dst_pk,
        "derived": True, "owner_tier": edge_rules()[r.mirror].owner_tier, "mirror_of": edge["id"],
        "via": edge["label"], "valid_from": edge["valid_from"], "valid_to": edge["valid_to"],
        "confidence_band": edge["confidence_band"], "props": props,
    }
    if r.mirror_dir != "forward":
        if r.container != r.mirror_container:
            m["dst_container"] = r.container
        if sv:
            m["dst_label"], m["dst_name"] = sv.get("label"), sv.get("name")
            m["dst_is_hub"] = bool(sv.get("is_hub", False))
    else:
        for k in ("dst_label", "dst_name", "dst_is_hub", "dst_container"):
            if k in edge:
                m[k] = edge[k]
    for k in ("confidence", "evidence_kind", "confidence_reasons", "sources_seen", "confidence_model"):
        if k in edge:
            m[k] = edge[k]
    if r.mirror == "impacts":
        m["dep_type"] = edge.get("dep_type") or "hard"
    elif "dep_type" in edge:
        m["dep_type"] = edge["dep_type"]
    m = {k: v for k, v in m.items() if v is not None}
    return r.mirror_container, m


def apply_changes(docs: Iterable[dict], *, containers: dict[str, object], source_container: str,
                  read_vertex: Callable[[str, str], dict | None]) -> dict:
    """Mirror-job body for one change-feed page: upsert mirrors of changed primary edges, and
    refresh copied target fields when a vertex changes. Idempotent (deterministic ids)."""
    stats = {"mirrors": 0, "refreshed": 0}
    for d in docs:
        if d.get("doc_type") == "edge" and not d.get("derived"):
            sv = read_vertex(d["src"], d["src_pk"])
            out = mirror_for(d, sv)
            if out:
                cname, m = out
                containers[cname].upsert_item(m)
                stats["mirrors"] += 1
        elif d.get("doc_type") == "vertex" and source_container == "estate":
            stats["refreshed"] += refresh_copied_fields(containers["estate"], d)
    return stats


def refresh_copied_fields(estate, vertex: dict) -> int:
    """A vertex changed: update dst_label / dst_name / dst_is_hub on primary edges that point at it.
    They are found through the mirrors stored in the vertex's own partition."""
    n = 0
    mirrors = estate.query_items(
        "SELECT c.mirror_of, c.dst_pk FROM c WHERE c.doc_type = 'edge' AND c.derived = true AND IS_DEFINED(c.mirror_of) "
        "AND c.via != 'serves' AND c.via != 'realizes' AND c.via != 'flow_from'", partition_key=vertex["pk"])
    for m in mirrors:
        try:
            estate.patch_item(m["mirror_of"], m["dst_pk"], [
                {"op": "set", "path": "/dst_label", "value": vertex.get("label")},
                {"op": "set", "path": "/dst_name", "value": vertex.get("name")},
                {"op": "set", "path": "/dst_is_hub", "value": bool(vertex.get("is_hub", False))}])
            n += 1
        except CosmosResourceNotFoundError:
            continue
    return n


def rebuild_all(source, *, containers: dict[str, object], source_container: str,
                read_vertex: Callable[[str, str], dict | None]) -> dict:
    """Regenerate every mirror from the primaries (on demand or weekly). Proves mirrors are derived."""
    prim = source.query_items("SELECT * FROM c WHERE c.doc_type = 'edge' AND c.derived = false",
                              enable_cross_partition_query=True)
    return apply_changes(prim, containers=containers, source_container="__rebuild__", read_vertex=read_vertex)


class CosmosChangeFeed:
    """Change-feed pull model (latest-version mode) with a saved continuation token.
    Verify the continuation handling against the SDK in P2-T2 (emulator / test account)."""

    def __init__(self, container, state_store, name: str):
        self.c, self.state, self.name = container, state_store, name

    def pages(self):
        token = self.state.get(self.name)
        kw = {"continuation": token} if token else {"start_time": "Beginning"}
        feed = self.c.query_items_change_feed(**kw)
        batch = list(feed)
        new_token = self.c.client_connection.last_response_headers.get("etag")
        return batch, new_token

    def commit(self, token: str) -> None:
        self.state.put(self.name, token)


class LeaseStateStore:
    """Continuation tokens kept in the small `leases` container (pk = /id)."""

    def __init__(self, leases):
        self.c = leases

    def get(self, name):
        try:
            return self.c.read_item(item=name, partition_key=name).get("token")
        except CosmosResourceNotFoundError:
            return None

    def put(self, name, token):
        self.c.upsert_item({"id": name, "pk": name, "token": token})
