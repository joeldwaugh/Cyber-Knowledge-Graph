"""Staging a framework or crosswalk version onto its own shelf (DESIGN 2.5).

- A shelf is one logical partition pk = <framework>@<version> in the `frameworks` container.
- Every loader write is a transactional batch whose FIRST operation is a conditional patch of the
  shelf manifest `_shelf` (filter: locked = false). If the shelf is locked the whole batch fails
  and nothing is written: the lock check and the write are one atomic step.
- Staged data is invisible: readers find versions only through registry pointers.
- Upserts with deterministic ids make every load idempotent.
"""
from __future__ import annotations

import json
from typing import Iterable

from azure.cosmos.exceptions import CosmosBatchOperationError, CosmosResourceNotFoundError

from . import LOADER_VERSION, SCHEMA_VERSION
from .ids import manifest_sha256, now_iso
from .schema_rules import validate_doc

MAX_BATCH_OPS = 100
MAX_BATCH_BYTES = 1_800_000  # stay under the 2 MB batch limit
LOCK_FILTER = "FROM c WHERE c.locked = false"


class ShelfLocked(Exception):
    pass


class StagingError(Exception):
    pass


REG_CONF = {"confidence": 1.0, "confidence_band": "high"}


def _batches(docs: list[dict]) -> Iterable[list[dict]]:
    cur, size = [], 0
    for d in docs:
        n = len(json.dumps(d, ensure_ascii=False).encode())
        if n > 1_900_000:
            raise StagingError(f"{d['id']} is {n} bytes; Cosmos items are limited to 2 MB")
        if cur and (len(cur) >= MAX_BATCH_OPS - 1 or size + n > MAX_BATCH_BYTES):
            yield cur
            cur, size = [], 0
        cur.append(d)
        size += n
    if cur:
        yield cur


def ensure_shelf(frameworks, shelf: str, *, framework: str, version: str, publisher: str | None,
                 released: str | None, source_format: str | None, source_uri: str | None) -> dict:
    try:
        sh = frameworks.read_item(item="_shelf", partition_key=shelf)
    except CosmosResourceNotFoundError:
        sh = {"id": "_shelf", "pk": shelf, "doc_type": "shelf", "label": "ShelfManifest",
              "schema_version": SCHEMA_VERSION, "framework": framework, "version": version, "locked": False,
              "write_seq": 0, "publisher": publisher, "released": released, "source_format": source_format,
              "source_uri": source_uri, "loader_version": LOADER_VERSION}
        sh = {k: v for k, v in sh.items() if v is not None}
        validate_doc(sh)
        sh = frameworks.create_item(sh)
    if sh.get("locked"):
        raise ShelfLocked(f"shelf {shelf} is locked (promoted). A new version needs a new shelf.")
    return sh


def write_locked_batches(container, shelf: str, docs: list[dict]) -> int:
    """Upsert docs into one shelf partition, each batch guarded by the shelf lock check."""
    n = 0
    for chunk in _batches(docs):
        ops = [("patch", ("_shelf", [{"op": "incr", "path": "/write_seq", "value": 1}]),
                {"filter_predicate": LOCK_FILTER})]
        ops += [("upsert", (d,)) for d in chunk]
        try:
            container.execute_item_batch(batch_operations=ops, partition_key=shelf)
        except CosmosBatchOperationError as e:
            if e.error_index == 0:
                raise ShelfLocked(f"shelf {shelf} became locked during the load; nothing in this batch was written") from e
            raise StagingError(f"batch failed at op {e.error_index}: {e.message}") from e
        n += len(chunk)
    return n


def _diff(frameworks, current_shelf: str | None, docs: list[dict]) -> tuple[int, int, int]:
    if not current_shelf:
        return sum(1 for d in docs if d["doc_type"] == "vertex"), 0, 0
    old = {r["key"]: (r.get("name"), r.get("summary")) for r in frameworks.query_items(
        "SELECT c.key, c.name, c.summary FROM c WHERE c.doc_type = 'vertex' AND IS_DEFINED(c.key)",
        partition_key=current_shelf)}
    new = {d["key"]: (d.get("name"), d.get("summary")) for d in docs if d["doc_type"] == "vertex" and d.get("key")}
    added = len(new.keys() - old.keys())
    retired = len(old.keys() - new.keys())
    changed = sum(1 for k in new.keys() & old.keys() if new[k] != old[k])
    return added, changed, retired


def stage(frameworks, *, framework: str, version: str, docs: list[dict], staged_by: str,
          requested_by: str | None = None, publisher: str | None = None, released: str | None = None,
          source_format: str | None = None, source_uri: str | None = None,
          change_class: str = "t0.framework.promote", now: str | None = None) -> dict:
    """Validate, write a shelf and record a staged ChangeSet. Returns the ChangeSet document.
    The build lead stages; the build owner approves (promote.py). Nothing becomes visible here."""
    now = now or now_iso()
    shelf = f"{framework}@{version}"
    for d in docs:
        if d["pk"] != shelf:
            raise StagingError(f"{d['id']} has pk {d['pk']}, expected {shelf}")
        validate_doc(d)
    manifest = manifest_sha256(docs)
    ensure_shelf(frameworks, shelf, framework=framework, version=version, publisher=publisher, released=released,
                 source_format=source_format, source_uri=source_uri)
    write_locked_batches(frameworks, shelf, docs)
    n_v = sum(1 for d in docs if d["doc_type"] == "vertex")
    frameworks.patch_item("_shelf", shelf, [
        {"op": "set", "path": "/manifest_sha256", "value": manifest},
        {"op": "set", "path": "/item_count", "value": n_v},
        {"op": "set", "path": "/edge_count", "value": len(docs) - n_v}], filter_predicate=LOCK_FILTER)

    try:
        ptr = frameworks.read_item(item=f"fw:{framework}", partition_key="registry")
    except CosmosResourceNotFoundError:
        ptr = {}
    if version in (ptr.get("current"), ptr.get("previous")):
        raise StagingError(f"{shelf} is already live; it can't be re-staged")
    added, changed, retired = _diff(frameworks, f"{framework}@{ptr['current']}" if ptr.get("current") else None, docs)

    reg = []
    fw = {"id": f"framework:{framework}", "pk": "registry", "doc_type": "vertex", "label": "Framework",
          "schema_version": SCHEMA_VERSION, "key": framework, "name": framework, "tier": "registry",
          "publisher": publisher, **REG_CONF}
    fv = {"id": f"fv:{shelf}", "pk": "registry", "doc_type": "vertex", "label": "FrameworkVersion",
          "schema_version": SCHEMA_VERSION, "key": shelf, "name": shelf, "tier": "registry", "framework": framework,
          "version": version, "status": "staged", "released": released, "source_format": source_format,
          "source_uri": source_uri, **REG_CONF}
    seq = sum(1 for _ in frameworks.query_items(
        "SELECT c.id FROM c WHERE c.doc_type = 'change_set' AND c.target_shelf = @s",
        parameters=[{"name": "@s", "value": shelf}], partition_key="registry")) + 1
    cs = {"id": f"cs:{shelf}:{seq}", "pk": "registry", "doc_type": "change_set", "label": "ChangeSet",
          "schema_version": SCHEMA_VERSION, "cs_state": "staged", "change_class": change_class,
          "framework": framework, "version": version, "target_shelf": shelf, "manifest_sha256": manifest,
          "staged_by": staged_by, "requested_by": requested_by, "diff_added": added, "diff_changed": changed,
          "diff_retired": retired, "summary": f"{shelf}: +{added} ~{changed} -{retired} (staged {now})"}
    for d in (fw, fv, cs):
        clean = {k: v for k, v in d.items() if v is not None}
        validate_doc(clean)
        reg.append(clean)
    try:
        cur_fv = frameworks.read_item(item=fv["id"], partition_key="registry")
        if cur_fv.get("status") not in ("staged", None):
            raise StagingError(f"{shelf} has status {cur_fv['status']}")
    except CosmosResourceNotFoundError:
        pass
    frameworks.execute_item_batch(batch_operations=[("upsert", (reg[0],)), ("upsert", (reg[1],)),
                                                    ("create", (reg[2],))], partition_key="registry")
    return reg[2]
