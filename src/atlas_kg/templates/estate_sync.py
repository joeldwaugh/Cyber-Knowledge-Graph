"""TEMPLATE: estate sync pipeline (one per system of record). Runs inside the organisation only.

Write rule (DESIGN 2.5): a vertex and its own outgoing edges share a partition (pk = id) and are
written in ONE transactional batch, with an ETag check on the vertex so two syncs can't overwrite
each other. Facts that stopped being true are closed (valid_to = now), never deleted. Mirrors are
written later by the mirror job from the change feed.

Implement SourceAdapter.records() for your system of record (CMDB, Azure Resource Graph, Entra ID,
OCI IAM, AD, ITSM ...). The example adapter reads the SYNTHETIC example file only.
"""
from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass
from typing import Iterable, Iterator, Protocol

from azure.cosmos.exceptions import CosmosBatchOperationError, CosmosResourceNotFoundError

from .. import SCHEMA_VERSION
from ..ids import OPEN, edge_id, now_iso
from ..schema_rules import validate_doc


@dataclass
class Record:
    vertex: dict           # estate vertex document (pk = id)
    out_edges: list[dict]  # primary edges from this vertex (pk = vertex id)


class SourceAdapter(Protocol):
    sor: str               # e.g. "cmdb"
    identity: str          # the sync job's managed identity (attributed_to)

    def records(self) -> Iterator[Record]: ...


def make_edge(label: str, src: dict, dst_id: str, dst_label: str, *, dst_name: str | None = None,
              valid_from: str, confidence: float, band: str, run_id: str, attributed_to: str,
              dst_container: str | None = None, dst_pk: str | None = None, **extra) -> dict:
    e = {"id": edge_id(label, src["id"], dst_id, valid_from), "pk": src["pk"], "doc_type": "edge", "label": label,
         "schema_version": SCHEMA_VERSION, "src": src["id"], "src_pk": src["pk"], "dst": dst_id,
         "dst_pk": dst_pk or dst_id, "dst_label": dst_label, "dst_name": dst_name or dst_id, "derived": False,
         "owner_tier": "T3", "valid_from": valid_from, "valid_to": OPEN, "confidence": confidence,
         "confidence_band": band, "generated_by": run_id, "attributed_to": attributed_to, "authority": "sync"}
    if dst_container:
        e["dst_container"] = dst_container
    e.update(extra)
    return e


def sync(estate, adapter: SourceAdapter, *, run_id: str | None = None, now: str | None = None,
         dry_run: bool = False) -> dict:
    now = now or now_iso()
    run_id = run_id or f"sync:{adapter.sor}:{now}"
    stats = {"vertices": 0, "edges": 0, "closed": 0, "conflicts": 0}
    for rec in adapter.records():
        v = {**rec.vertex, "generated_by": run_id, "attributed_to": adapter.identity, "last_synced": now}
        validate_doc(v)
        for e in rec.out_edges:
            validate_doc(e)
        if dry_run:
            stats["vertices"] += 1
            stats["edges"] += len(rec.out_edges)
            continue
        try:
            cur = estate.read_item(item=v["id"], partition_key=v["pk"])
            first = ("replace", (v["id"], v), {"if_match_etag": cur["_etag"]})
        except CosmosResourceNotFoundError:
            first = ("create", (v,))
        keep = {e["id"] for e in rec.out_edges}
        stale = [e for e in estate.query_items(
            "SELECT c.id FROM c WHERE c.doc_type = 'edge' AND c.derived = false AND c.attributed_to = @me "
            "AND c.valid_to = @open", parameters=[{"name": "@me", "value": adapter.identity},
                                                   {"name": "@open", "value": OPEN}],
            partition_key=v["pk"]) if e["id"] not in keep]
        ops = [first] + [("upsert", (e,)) for e in rec.out_edges] + \
              [("patch", (s["id"], [{"op": "set", "path": "/valid_to", "value": now}])) for s in stale]
        for i in range(0, len(ops), 100):  # first chunk carries the ETag-checked vertex write
            try:
                estate.execute_item_batch(batch_operations=ops[i:i + 100], partition_key=v["pk"])
            except CosmosBatchOperationError as err:
                if i == 0 and err.error_index == 0:
                    stats["conflicts"] += 1   # another sync changed the vertex; retry next run
                    break
                raise
        stats["vertices"] += 1
        stats["edges"] += len(rec.out_edges)
        stats["closed"] += len(stale)
    return stats


class ExampleFileAdapter:
    """Reads examples/synthetic/estate-example.json. SYNTHETIC EXAMPLE DATA ONLY."""
    sor = "example"
    identity = "mi-example-sync"

    def __init__(self, path: str | pathlib.Path):
        data = json.loads(pathlib.Path(path).read_text())
        assert data.get("_notice", "").startswith("SYNTHETIC EXAMPLE DATA"), "refusing a non-example file"
        self.docs = data["documents"]

    def records(self) -> Iterator[Record]:
        verts = [d for d in self.docs if d["doc_type"] == "vertex"]
        edges = [d for d in self.docs if d["doc_type"] == "edge" and not d.get("derived")]
        for v in verts:
            yield Record(v, [e for e in edges if e["pk"] == v["pk"]])


def iter_example(path) -> Iterable[dict]:
    return ExampleFileAdapter(path).docs
