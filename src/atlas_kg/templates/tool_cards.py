"""TEMPLATE: tool-card (T2) sync. Runs inside the organisation only.

Cards describe how to ask a tool and point to the MCP gateway for permission (gateway_tool_ref). They never
store gateway access lists, approval levels or credentials (those stay in the gateway and its vault).
Public product facts (license, retention, latency, normalization, cloud availability) may be set
here with facts_source + facts_checked_at; organisation facts (licensed? onboarded?) are set only by
the sync inside the organisation and feed the coverage job.
"""
from __future__ import annotations

from .. import SCHEMA_VERSION
from ..ids import OPEN, edge_id
from ..schema_rules import validate_doc


def card(card_id: str, domain: str, *, tool_name: str, answers: list[str], status: str = "candidate", **facts) -> dict:
    d = {"id": card_id, "pk": f"tools:{domain}", "doc_type": "vertex", "label": "Tool", "schema_version": SCHEMA_VERSION,
         "tier": "T2", "key": card_id.split(":", 1)[-1], "name": tool_name, "tool_name": tool_name, "answers": answers,
         "status": status, "valid_from": "2026-01-01", "valid_to": OPEN, **facts}
    validate_doc(d)
    return d


def tool_edge(label: str, card_doc: dict, dst_id: str, dst_pk: str, dst_label: str, *, dst_container: str,
              valid_from: str = "2026-01-01", **props) -> dict:
    e = {"id": edge_id(label, card_doc["id"], dst_id, valid_from), "pk": card_doc["pk"], "doc_type": "edge",
         "label": label, "schema_version": SCHEMA_VERSION, "src": card_doc["id"], "src_pk": card_doc["pk"],
         "dst": dst_id, "dst_pk": dst_pk, "dst_label": dst_label, "dst_name": dst_id, "dst_container": dst_container,
         "derived": False, "owner_tier": "T2", "valid_from": valid_from, "valid_to": OPEN, "confidence": 1.0,
         "confidence_band": "high", "authority": "org_overlay", "props": props}
    validate_doc(e)
    return e


def sync_cards(tools, docs: list[dict]) -> int:
    """Upsert cards and their primary edges (mirrors come from the mirror job)."""
    for d in docs:
        validate_doc(d)
        tools.upsert_item(d)
    return len(docs)
