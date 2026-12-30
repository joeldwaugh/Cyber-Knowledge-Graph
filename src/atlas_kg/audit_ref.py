"""Verify signed gateway audit references on the Admin MCP write path (G9 / OI-03).

Wardthread issues a signed `gateway_audit_ref`. Chartthread must not trust a
caller-supplied string. Before any promote or rollback, this module checks the
Ed25519 signature, workflow ID, approver, expiry, decision, and argument hash.
Keys come from configuration. A missing or invalid reference denies the write.

Contract: https://github.com/joeldwaugh/Agentic-AI-Control-Plane/blob/main/chartthread-audit-ref-contract.md
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import re
import time
from typing import Any, Mapping

import rfc8785
import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from .config import get_config

WORKFLOW_ID = re.compile(r"^[0-9a-f]{32}$")
SIGNED_FIELDS = (
    "audit_id",
    "gen_ai.run.id",
    "decision",
    "rule_id",
    "approver",
    "action",
    "arguments_sha256",
    "issued_at",
    "expires_at",
    "issuer",
)
REQUIRED_FIELDS = (
    "audit_id",
    "gen_ai.run.id",
    "decision",
    "issued_at",
    "expires_at",
    "issuer",
    "signature",
)
ALLOWED_DECISIONS = {"allow", "deny", "needs_approval", "escalate"}


class AuditRefError(ValueError):
    """The gateway audit reference is missing or failed a required check."""


def canonical_bytes(obj: Any) -> bytes:
    """RFC 8785 canonical JSON. NaN and Infinity are rejected."""
    _reject_nonfinite(obj)
    try:
        return rfc8785.dumps(obj)
    except rfc8785.CanonicalizationError as e:
        raise AuditRefError(f"cannot canonicalize value: {e}") from e


def arguments_sha256(arguments: Any) -> str:
    """SHA-256 of the RFC 8785 canonical form of the write arguments."""
    return hashlib.sha256(canonical_bytes(arguments)).hexdigest()


def payload_for(ref: Mapping[str, Any]) -> dict:
    """Fields covered by the Ed25519 signature. Signature, key_id and schema are excluded."""
    return {
        "audit_id": ref["audit_id"],
        "gen_ai.run.id": ref["gen_ai.run.id"],
        "decision": ref["decision"],
        "rule_id": ref.get("rule_id", ""),
        "approver": ref.get("approver", ""),
        "action": ref.get("action", ""),
        "arguments_sha256": ref.get("arguments_sha256", ""),
        "issued_at": ref["issued_at"],
        "expires_at": ref["expires_at"],
        "issuer": ref["issuer"],
    }


def key_id_for(public_pem: bytes | str) -> str:
    """Key identifier used by the Control Plane testbed: ed25519: plus 16 hex digits."""
    raw = public_pem.encode() if isinstance(public_pem, str) else public_pem
    digest = hashlib.sha256(canonical_bytes({"pem": raw.decode()})).hexdigest()
    return "ed25519:" + digest[:16]


def parse_audit_ref(raw: Any) -> dict:
    """Require a structured signed object. A bare string is not trusted."""
    if raw is None or raw == "" or raw == {}:
        raise AuditRefError("a gateway approval reference is required")
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise AuditRefError("a gateway approval reference is required")
        if text[0] not in "{[":
            raise AuditRefError("gateway_audit_ref must be a signed object, not a bare string")
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as e:
            raise AuditRefError("gateway_audit_ref is not valid JSON") from e
    if not isinstance(raw, dict):
        raise AuditRefError("gateway_audit_ref must be a signed object")
    return raw


def load_audit_keys(*, keys: Mapping[str, str | bytes] | None = None) -> dict[str, bytes]:
    """Load gateway Ed25519 public keys from the given mapping or from configuration.

    Configuration sources, later overriding earlier:
    - `gateway.audit_keys_file` / `ATLAS_GATEWAY_AUDIT_KEYS_FILE`
    - `gateway.public_key_path` / `ATLAS_GATEWAY_PUBLIC_KEY_PATH`
    - `ATLAS_GATEWAY_PUBLIC_KEY` (PEM text)
    """
    if keys is not None:
        return {str(k): _as_pem_bytes(v) for k, v in keys.items()}

    loaded: dict[str, bytes] = {}
    cfg = get_config()
    gw = cfg.data.get("gateway") or {}
    keys_file = (os.environ.get("ATLAS_GATEWAY_AUDIT_KEYS_FILE") or gw.get("audit_keys_file") or "").strip()
    pem_path = (os.environ.get("ATLAS_GATEWAY_PUBLIC_KEY_PATH") or gw.get("public_key_path") or "").strip()
    pem_text = (os.environ.get("ATLAS_GATEWAY_PUBLIC_KEY") or "").strip()

    if keys_file:
        loaded.update(_load_keys_file(pathlib.Path(keys_file)))
    if pem_path:
        pem = pathlib.Path(pem_path).read_bytes()
        loaded[key_id_for(pem)] = pem
    if pem_text:
        pem = pem_text.encode() if "BEGIN" in pem_text else pem_text.replace("\\n", "\n").encode()
        loaded[key_id_for(pem)] = pem
    return loaded


def verify_audit_ref(
    raw: Any,
    *,
    expected_workflow_id: str,
    expected_approver: str,
    expected_arguments: Any,
    keys: Mapping[str, str | bytes] | None = None,
    expected_issuer: str | None = None,
    now: int | None = None,
) -> dict:
    """Verify a signed gateway audit reference. Raises AuditRefError on any failure."""
    ref = parse_audit_ref(raw)
    for field in REQUIRED_FIELDS:
        if field not in ref or ref[field] in (None, ""):
            raise AuditRefError(f"audit reference missing {field}")
    workflow_id = ref["gen_ai.run.id"]
    if not isinstance(workflow_id, str) or not WORKFLOW_ID.match(workflow_id):
        raise AuditRefError("audit reference workflow ID is not a 128-bit hex value")
    if not expected_workflow_id:
        raise AuditRefError("workflow ID is required")
    if not WORKFLOW_ID.match(expected_workflow_id):
        raise AuditRefError("request workflow ID is not a 128-bit hex value")

    public_keys = load_audit_keys(keys=keys)
    if not public_keys:
        raise AuditRefError("no gateway public keys are configured")
    pem = _select_key(ref, public_keys)
    try:
        _verify_ed25519(pem, payload_for(ref), ref["signature"])
    except AuditRefError:
        raise
    except Exception as e:  # noqa: BLE001
        raise AuditRefError("audit reference signature verification failed") from e

    clock = int(now if now is not None else time.time())
    try:
        expires_at = int(ref["expires_at"])
        issued_at = int(ref["issued_at"])
    except (TypeError, ValueError) as e:
        raise AuditRefError("audit reference timestamps must be Unix seconds") from e
    if clock >= expires_at:
        raise AuditRefError("audit reference expired")
    if issued_at > clock + 60:
        raise AuditRefError("audit reference issued_at is in the future")

    if workflow_id != expected_workflow_id:
        raise AuditRefError("audit reference workflow ID mismatch")
    if (ref.get("approver") or "") != expected_approver:
        raise AuditRefError("audit reference approver mismatch")
    if ref.get("arguments_sha256") != arguments_sha256(expected_arguments):
        raise AuditRefError("audit reference argument hash mismatch")
    decision = ref.get("decision")
    if decision not in ALLOWED_DECISIONS:
        raise AuditRefError("audit reference decision is not recognised")
    if decision != "allow":
        raise AuditRefError(f"audit reference decision is {decision}, not allow")

    issuer = (expected_issuer if expected_issuer is not None
              else (get_config().data.get("gateway") or {}).get("issuer") or "")
    if issuer and ref.get("issuer") != issuer:
        raise AuditRefError("audit reference issuer mismatch")

    return {
        "verified": True,
        "audit_id": ref["audit_id"],
        "workflow_id": workflow_id,
        "approver": ref.get("approver", ""),
        "issuer": ref.get("issuer", ""),
        "key_id": ref.get("key_id") or key_id_for(pem),
    }


def write_arguments(*, action: str, workflow_id: str, approver_identity: str, **fields: Any) -> dict:
    """Canonical argument object hashed into `arguments_sha256` for an admin write."""
    args = {"action": action, "workflow_id": workflow_id, "approver_identity": approver_identity}
    args.update(fields)
    return args


def _select_key(ref: Mapping[str, Any], keys: Mapping[str, bytes]) -> bytes:
    kid = ref.get("key_id")
    if kid:
        if kid not in keys:
            raise AuditRefError(f"unknown gateway key_id {kid}")
        return keys[kid]
    if len(keys) == 1:
        return next(iter(keys.values()))
    raise AuditRefError("audit reference missing key_id")


def _verify_ed25519(public_pem: bytes, payload: Mapping[str, Any], signature_b64: str) -> None:
    try:
        key = load_pem_public_key(public_pem)
        if not isinstance(key, Ed25519PublicKey):
            raise AuditRefError("gateway public key is not Ed25519")
        sig = base64.b64decode(signature_b64, validate=True)
        key.verify(sig, canonical_bytes(payload))
    except AuditRefError:
        raise
    except (InvalidSignature, ValueError, TypeError) as e:
        raise AuditRefError("audit reference signature verification failed") from e


def _load_keys_file(path: pathlib.Path) -> dict[str, bytes]:
    if not path.is_file():
        raise AuditRefError(f"gateway audit keys file not found: {path}")
    text = path.read_text()
    stripped = text.lstrip()
    if stripped.startswith("-----BEGIN PUBLIC KEY-----"):
        pem = text.encode()
        return {key_id_for(pem): pem}
    doc = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    if isinstance(doc, str) and "BEGIN PUBLIC KEY" in doc:
        pem = doc.encode()
        return {key_id_for(pem): pem}
    if not isinstance(doc, Mapping):
        raise AuditRefError(f"{path}: keys file must be a mapping")
    if "keys" in doc and isinstance(doc["keys"], Mapping):
        doc = doc["keys"]
    out: dict[str, bytes] = {}
    base = path.parent
    for kid, value in doc.items():
        pem = _entry_to_pem(value, base)
        computed = key_id_for(pem)
        out[str(kid) if kid else computed] = pem
        out.setdefault(computed, pem)
    return out


def _entry_to_pem(value: Any, base: pathlib.Path) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        if "BEGIN PUBLIC KEY" in value:
            return value.encode()
        p = pathlib.Path(value)
        if not p.is_file():
            p = base / value
        if p.is_file():
            return p.read_bytes()
        raise AuditRefError(f"gateway public key path not found: {value}")
    if isinstance(value, Mapping):
        if value.get("pem"):
            return _as_pem_bytes(value["pem"])
        path = value.get("path") or value.get("pem_path")
        if path:
            return _entry_to_pem(str(path), base)
    raise AuditRefError("gateway key entry must be a PEM string or a path")


def _as_pem_bytes(value: str | bytes) -> bytes:
    return value if isinstance(value, (bytes, bytearray)) else str(value).encode()


def _reject_nonfinite(value: Any) -> None:
    if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
        raise AuditRefError(f"cannot canonicalize non-finite number {value!r}")
    if isinstance(value, dict):
        for v in value.values():
            _reject_nonfinite(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _reject_nonfinite(v)
