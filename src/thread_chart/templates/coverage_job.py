"""TEMPLATE: nightly telemetry-coverage job (DESIGN 2.12). Runs inside the organisation only.

For every expected (item, signal, source) triple from CoverageExpectation registry documents, write
a telemetry_coverage edge item -> tool card (derived, owner_tier T2) and a flat cov_<signal> summary
on the item, plus coverage_gaps (signals with no visibility) and coverage_at_source (signals that are
not in the SIEM but queryable at the source). "unknown" is written explicitly when no evidence was gathered.
Coverage is about visibility; it is never folded into confidence.
"""
from __future__ import annotations

from typing import Callable

from .. import SCHEMA_VERSION
from ..ids import OPEN, edge_id

# Best status wins per signal. queryable_at_source (not in the SIEM, queryable at the source) ranks
# just below covered: it is visibility, not a blind spot (DESIGN 2.12).
RANK = {"covered": 0, "queryable_at_source": 1, "partial": 2, "unknown": 3, "not_covered": 4}
VISIBLE = frozenset({"covered", "queryable_at_source"})


def evaluate(item: dict, expectations: list[dict], evidence: Callable[[dict, str, str], dict | None],
             *, now: str, tool_pk: Callable[[str], str]) -> tuple[list[dict], dict]:
    """Return (coverage edges, patch for the item's summary fields).
    evidence(item, signal, tool_card_id) -> {"status", "reason", "evidence", "last_event_at"} or None."""
    edges, per_signal = [], {}
    for exp in expectations:
        if exp["expect_label"] != item["label"]:
            continue
        sig = exp["signal"]
        for tool in exp.get("candidate_tools") or []:
            ev = evidence(item, sig, tool) or {"status": "unknown", "reason": "not_evaluated"}
            props = {"signal": sig, "coverage_status": ev["status"], "coverage_reason": ev.get("reason", "not_evaluated"),
                     "checked_at": now}
            for k in ("evidence", "last_event_at"):
                if ev.get(k):
                    props[k] = ev[k]
            edges.append({"id": edge_id("telemetry_coverage", item["id"], f"{tool}|{sig}", "cov"), "pk": item["pk"],
                          "doc_type": "edge", "label": "telemetry_coverage", "schema_version": SCHEMA_VERSION,
                          "src": item["id"], "src_pk": item["pk"], "dst": tool, "dst_pk": tool_pk(tool),
                          "dst_label": "Tool", "dst_container": "tools", "derived": True, "owner_tier": "T2",
                          "valid_from": "1970-01-01", "valid_to": OPEN, "confidence": 1.0, "confidence_band": "high",
                          "props": props})
            best = per_signal.get(sig)
            if best is None or RANK[ev["status"]] < RANK[best[0]]:
                per_signal[sig] = (ev["status"], ev.get("reason", "not_evaluated"))
    patch = {f"cov_{s}": st for s, (st, _) in per_signal.items()}
    patch["coverage_gaps"] = sorted(f"{s}:{r}" for s, (st, r) in per_signal.items() if st not in VISIBLE)
    patch["coverage_at_source"] = sorted(s for s, (st, _) in per_signal.items() if st == "queryable_at_source")
    return edges, patch
