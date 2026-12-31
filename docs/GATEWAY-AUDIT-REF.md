# Signed gateway audit references

The admin MCP server can promote or roll back a framework version. Those writes need a human
approval. This note explains how the server checks that approval, first in plain English, then
with the field-level contract.

The Wardthread side of the contract is in the Control Plane repository:

- [THREAD specification, section 7](https://github.com/joeldwaugh/Agentic-AI-Control-Plane/blob/main/thread-spec.md)
- [Chartthread contract for `gateway_audit_ref`](https://github.com/joeldwaugh/Agentic-AI-Control-Plane/blob/main/chartthread-audit-ref-contract.md)

Current Wardthread code lives in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward).
The signed-audit helper is
[`thread-ward/src/thread_ward/audit_ref.py`](https://github.com/joeldwaugh/thread-ward/blob/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward/audit_ref.py)
at commit `eedbd849e79b7b66c2f9121b83ad69d814d4053c`. Proofthread lives in
[joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof). Holdthread architecture
prose and the shared contracts stay in the Control Plane.

That contract is what closes gap G9 on the gateway side. This repository implements the matching
check on the Admin MCP write path (open item OI-03).

## Plain English

A promotion is a write. The admin server used to accept whatever approval reference the caller
typed in. A caller could invent a reference, reuse someone else's, or change the change-set id
after a person had approved a different one.

The gateway now issues a **signed** reference when it records a decision. The admin server checks
that signature with a public key the deploying organization configured. It also checks that the
reference belongs to this workflow, names this approver, has not expired, and was issued for
exactly these write arguments. If any check fails, the write is refused and the reason is written
to the audit log. A missing reference is also a refusal. The server does not fall back to trusting
the caller.

The public key is not a secret, but it must come from configuration the operator controls, never
from the caller and never from a value baked into the code. Private keys stay on the gateway.

## What the server checks

Before `promote` or `rollback` writes anything, the server requires:

1. A structured `gateway_audit_ref` object. A bare string such as `gateway:audit:1` is refused.
2. An Ed25519 signature over the canonical payload, verified with a configured public key.
3. `expires_at` still in the future (Unix seconds).
4. `gen_ai.run.id` equal to the request `workflow_id` (THREAD workflow ID / `thread.run_id`).
5. `approver` equal to `approver_identity`.
6. `arguments_sha256` equal to the SHA-256 of the RFC 8785 canonical write arguments.
7. `decision` equal to `allow`.

Any failure returns `{"refused": "<reason>"}` and records `admin_write_denied` on the
`atlas.audit` logger, with the reason.

## Practitioner detail

### Signed payload

The signature covers these fields only (`signature`, `key_id` and `schema` are excluded):

| Field | Meaning |
|---|---|
| `audit_id` | Unique id of the gateway decision record |
| `gen_ai.run.id` | THREAD workflow ID, 32 lowercase hex characters |
| `decision` | `allow`, `deny`, `needs_approval`, or `escalate` |
| `rule_id` | Policy rule that produced the decision |
| `approver` | Human approver bound to the workflow |
| `action` | Admin action named by the gateway |
| `arguments_sha256` | SHA-256 of the canonical write arguments |
| `issued_at` / `expires_at` | Unix seconds. Gateway default lifetime is 300 seconds |
| `issuer` | Gateway issuer name |

Canonical JSON is RFC 8785 (`rfc8785` 0.1.4), the same canonicalizer this repository uses for
shelf manifests. The signature is standard base64 of the Ed25519 signature. Public keys are PEM
SubjectPublicKeyInfo, the format the Control Plane testbed uses.

### Write arguments that are hashed

The hash binds the approval to the call that was approved. `gateway_audit_ref` itself is not
part of the hashed object.

Promote:

```json
{
  "action": "promote",
  "approver_identity": "<approver>",
  "change_set_id": "<change set id>",
  "workflow_id": "<32 lowercase hex characters>"
}
```

Rollback:

```json
{
  "action": "rollback",
  "approver_identity": "<approver>",
  "framework": "<framework>",
  "requested_by": "<requester>",
  "workflow_id": "<32 lowercase hex characters>"
}
```

If a caller changes any of those values after approval, the hash check fails and the write is
denied.

### Keys

Load keys from one or more of:

| Setting | Environment variable | Meaning |
|---|---|---|
| `gateway.audit_keys_file` | `ATLAS_GATEWAY_AUDIT_KEYS_FILE` | YAML or JSON mapping of `key_id` to a PEM string or path, or a PEM file |
| `gateway.public_key_path` | `ATLAS_GATEWAY_PUBLIC_KEY_PATH` | One Ed25519 public key PEM file |
| | `ATLAS_GATEWAY_PUBLIC_KEY` | One Ed25519 public key PEM in the environment |
| `gateway.issuer` | `ATLAS_GATEWAY_ISSUER` | If set, the signed `issuer` must match |

If `key_id` is present on the reference, it must name a configured key. If no keys are
configured, every approval-required write is refused.

Do not put a private key in this repository, in `config/atlas.yaml`, or in the example file.
Tests generate a throw-away keypair in fixtures.

### What is stored

After a successful check, the Approval document stores the verified `audit_id` in
`gateway_audit_ref`. The read-only graph MCP server has no write path and does not accept this
reference.

### Tests

`tests/test_audit_ref.py` covers a valid reference, a tampered signature, a wrong workflow ID,
an expired reference, an approver mismatch, an argument-hash mismatch after the approved
arguments change, and a missing reference. Published counts for those tests must cite a CI run
URL; see [TESTING.md](../TESTING.md).
