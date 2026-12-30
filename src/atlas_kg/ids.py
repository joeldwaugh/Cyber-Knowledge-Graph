"""ID, time and hashing helpers (DESIGN 2.2, 2.10)."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone

import rfc8785

OPEN = "9999-12-31"  # valid_to of a fact that is still true
_FORBIDDEN = re.compile(r"[/\\?#]")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_key(key: str) -> str:
    """Make a publisher key usable inside a Cosmos id (no / \\ ? #, no whitespace)."""
    k = _FORBIDDEN.sub("_", str(key).strip())
    return re.sub(r"\s+", "_", k)


def shelf_pk(ns: str, version: str) -> str:
    return f"{ns}@{version}"


def fw_id(ns: str, version: str, key: str) -> str:
    """T0 / T1 id: <ns>@<version>:<key>."""
    return f"{ns}@{version}:{safe_key(key)}"


def check_id(doc_id: str) -> str:
    if not doc_id or _FORBIDDEN.search(doc_id):
        raise ValueError(f"invalid Cosmos id: {doc_id!r}")
    if len(doc_id.encode()) > 1023:
        raise ValueError("Cosmos ids are limited to 1,023 bytes")
    return doc_id


def edge_id(label: str, src: str, dst: str, valid_from: str) -> str:
    """Deterministic edge id, so re-runs upsert instead of duplicating."""
    h = hashlib.sha256(f"{src}|{dst}|{valid_from}".encode()).hexdigest()[:32]
    return f"e~{label}~{h}"


def canonical(doc: dict) -> bytes:
    """RFC 8785 canonical JSON for manifest hashing.

    System fields (keys starting with `_`) and the provenance-run fields
    `generated_by`, `change_set` and `attributed_to` are left out. Field types
    are checked against the schema before serialization, so a value of the
    wrong type cannot be hashed. NaN and Infinity are rejected, as JCS requires.
    """
    from .schema_rules import validate_doc

    _reject_nonfinite(doc)
    validate_doc(doc)
    skip = {"generated_by", "change_set", "attributed_to"}
    cleaned = {k: v for k, v in doc.items() if k not in skip and not k.startswith("_")}
    try:
        return rfc8785.dumps(cleaned)
    except rfc8785.CanonicalizationError as e:
        raise ValueError(f"cannot canonicalize document {doc.get('id')}: {e}") from e


def _reject_nonfinite(value) -> None:
    """JCS forbids NaN and Infinity. Raise before any JSON is emitted."""
    if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
        raise ValueError(f"cannot canonicalize non-finite number {value!r}")
    if isinstance(value, dict):
        for v in value.values():
            _reject_nonfinite(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _reject_nonfinite(v)


def manifest_sha256(docs) -> str:
    """Order-independent hash over the publisher content of a shelf."""
    hs = sorted(hashlib.sha256(canonical(d)).hexdigest() for d in docs
                if d.get("doc_type") in ("vertex", "edge") and not d.get("derived"))
    return hashlib.sha256("\n".join(hs).encode()).hexdigest()


def strip_system(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if not k.startswith("_")}
