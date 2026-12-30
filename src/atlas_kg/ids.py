"""ID, time and hashing helpers (DESIGN 2.2, 2.10)."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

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


def _normalize_json(value):
    """Make JSON numbers hash the same after a store round trip.

    Cosmos and its emulator may return a whole number such as 1.0 as the integer 1.
    JSON itself treats those as the same number, so the manifest hash must too.
    """
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, dict):
        return {k: _normalize_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_json(v) for v in value]
    return value


def canonical(doc: dict) -> bytes:
    """Canonical JSON used for manifest hashing (sorted keys, no system or provenance-run fields)."""
    skip = {"generated_by", "change_set", "attributed_to"}
    cleaned = {k: _normalize_json(v) for k, v in doc.items() if k not in skip and not k.startswith("_")}
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def manifest_sha256(docs) -> str:
    """Order-independent hash over the publisher content of a shelf."""
    hs = sorted(hashlib.sha256(canonical(d)).hexdigest() for d in docs
                if d.get("doc_type") in ("vertex", "edge") and not d.get("derived"))
    return hashlib.sha256("\n".join(hs).encode()).hexdigest()


def strip_system(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if not k.startswith("_")}
