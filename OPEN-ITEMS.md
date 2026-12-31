# Open items

Status date: 2026-10-29 for OI-01 to OI-22 (America/New_York); OI-23 onward added when this
repository was prepared for sharing. Each item has an owner and says what closes it.

Owner key: **Maintainer** = decides. **Deployer** = done inside the deploying organization's own
environment. **Anyone** = can be done with public data only.

## Roles

| Role | Holder |
|---|---|
| Build owner (accountable, approver) | set by the deploying organization |
| Build lead (runs IaC and deploys, stages changes) | set by the deploying organization |
| Delegate approver (`graph-approver`) | not named yet (OI-14) |

The promote tool refuses a promotion staged by the same identity that approves it, so the build
lead and the approver must be different people once the build lead is assigned.

## Items

| ID | Item | Owner | Closes when |
|---|---|---|---|
| OI-01 | **Closed 2026-12-30.** Schema namespace URI moved to the canonical THREAD Architecture identifier `https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema`. `prefixes.atlas` is that namespace with a trailing slash (`https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema/`). Readers accept the previous identifier `https://atlas-kg.example/schema` and prefix `https://atlas-kg.example/schema/`. Generated artifacts were regenerated with `tools/gen_artifacts.py`. Signed and stored records were not rewritten. Closed in pull request #12. | Maintainer | closed: owned URI chosen and artifacts regenerated |
| OI-02 | Terraform has passed `fmt` and `validate` only. Region, names, network (private endpoint subnet, DNS zone), Log Analytics workspace and principals still to be set in `terraform.tfvars`; `plan` and `apply` have never been run | Deployer | the first `plan` is reviewed |
| OI-03 | **Closed 2026-12-30.** Admin MCP verifies the signed `gateway_audit_ref` before promote or rollback: Ed25519 signature, workflow ID, approver, expiry, decision and argument hash. Keys are loaded from config. A missing or invalid reference denies the write and records an audit event. Contract: [Chartthread `gateway_audit_ref` verification](https://github.com/joeldwaugh/thread-architecture/blob/main/chartthread-audit-ref-contract.md) and [THREAD Run ID specification section 7](https://github.com/joeldwaugh/thread-architecture/blob/main/thread-spec.md). Current Wardthread helper: [`thread-ward/src/thread_ward/audit_ref.py`](https://github.com/joeldwaugh/thread-ward/blob/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward/audit_ref.py) in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward). Proofthread: [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof). Implementation notes: [docs/GATEWAY-AUDIT-REF.md](docs/GATEWAY-AUDIT-REF.md) | Deployer | closed: verification added and tested with fixture keys |
| OI-04 | Change-feed pull model (continuation token in the `leases` container) is written against the SDK docs but not yet run against a real account | Anyone with a test account | `tests/test_export_emulator.py -m cosmos` plus a mirror-job run pass on a test account |
| OI-05 | Custom roles grant create, replace and upsert without delete. Confirm that patch and transactional batch are authorised by these data actions | Deployer | verified on a test account with Entra auth (the emulator has no RBAC) |
| OI-06 | 106 control references and 39 risk references in the CoSAI RFC point at Risk Map proposals that exist only on an unmerged fork branch. Only the official pinned commit is loaded | Maintainer | decide whether to wait for the merge or load that layer as `draft`; contributions to the CoSAI project itself are the maintainer's to make |
| OI-07 | ATLAS case studies, software and ATLAS-to-ATT&CK references are not loaded in Phase 1 | Anyone | loader extended and counts checked |
| OI-08 | CoSAI references to AITF (167) and ODIS (78) constructs have no shelf; kept as text on the correspondences | Maintainer | decide whether those become T0 shelves |
| OI-09 | License state per user group is unknown (see `docs/TELEMETRY-LICENSING.md`) | Deployer | answers recorded as registry data |
| OI-10 | Telemetry sources that are priced separately (server protection, cloud posture, SIEM, identity governance, OT monitoring) | Deployer | each is confirmed present, planned, or out of scope |
| OI-11 | Confidence weights and source-trust order are placeholders (`conf@1.0`) | Deployer | source ranking agreed; model version bumped |
| OI-12 | Snapshot retention (365 days by default) and whether to lock the WORM policy (irreversible) | Deployer | retention agreed; `lock_snapshot_policy` set |
| OI-13 | Approval policies with more than one approver are refused for now | Maintainer | multi-approver logic added if wanted |
| OI-14 | Named delegate approver | Deployer | named, and added with `atlas-load seed-policy` |
| OI-15 | Dashboard tool and the "firm" confidence threshold | Maintainer | decided |
| OI-16 | Tool-card facts still marked `[check]` | Anyone | confirmed from primary pages |
| OI-17 | `.terraform.lock.hcl` has linux_amd64 hashes only | Deployer | `terraform providers lock -platform=windows_amd64 -platform=darwin_arm64 -platform=linux_amd64` run and committed |
| OI-18 | Estate and tool sync adapters are templates with synthetic data; real adapters (CMDB, cloud, scanners, Entra) must be built inside the deploying organization | Deployer | adapters built and their sync tests pass |
| OI-19 | The MCP servers have no auth of their own. They must run behind an MCP gateway (or equivalent) with Entra auth, one managed identity per deployment | Deployer | hosting pattern chosen (Container Apps or AKS) and wired to the gateway |
| OI-20 | Microsoft MCP Server for Enterprise is still a preview; optional | Deployer | GA or a decision to skip |
| OI-21 | `leases` container (a fourth container, only for change-feed tokens) departs from the three-container design | Maintainer | accepted, or tokens moved into `frameworks/registry` |
| OI-22 | Pinned framework versions must be re-checked at each load and at least quarterly (ATT&CK v20.0 / v19.2, ATLAS v2026.12 / .11 / .08, D3FEND 1.6.0, OCSF 1.9.0, OSCAL 1.2.3 / 800-53 5.2.0, OTel semconv v1.44.0, CoSAI pins) | Anyone | next re-check logged in `CHANGELOG.md` |
| OI-23 | **Closed 2026-12-20.** Pin drift seen on 2026-12-03 and again on 2026-12-20: fresh downloads of the ATT&CK v20.0 bundles (Enterprise, ICS, Mobile) and the OCSF 1.9.0 `schema`, `categories` and `profiles` files had different SHA-256 values than `sources/fetched.lock.json` recorded on 2026-10-29. Reviewed: the ATT&CK `v20.0` tag was moved by the publisher on 2026-11-05, and the only difference in the newer ATT&CK bundles is one `created` timestamp per bundle (technique ids unchanged). The OCSF 1.9.0 export is served with the same byte size but different bytes; the pinned OCSF files were not available for a content comparison. `sources/fetched.lock.json` was refreshed to the 2026-12-20 downloads on 2026-12-20; the other recorded files were unchanged. Live shelf validation as of 2026-12-20 passed for ATT&CK Enterprise v20.0, D3FEND 1.6.0 and OCSF 1.9.0 | Maintainer | closed: differences reviewed and `sources/fetched.lock.json` refreshed on 2026-12-20 |
| OI-24 | **Closed 2026-12-20.** License chosen on 2026-12-20: Apache-2.0 for code and technical files, CC BY-NC 4.0 for documentation (see `LICENSE`, `LICENSE-APACHE`, `LICENSE-CC-BY-NC-4.0`) | Maintainer | closed: license chosen and `LICENSE` replaced |
| OI-25 | `docs/DESIGN.md` is a neutral edition of an internal plan: the roadmap, origin table (2.8), open questions and verification logs were left out | Maintainer | decide whether any of that should be rewritten for public readers |
| OI-26 | **Closed.** CI downloads the pinned public framework files, checks them against `sources/fetched.lock.json`, caches `.cache/sources`, and runs `pytest -m sources`. See `TESTING.md`. | Anyone | closed: CI caches and verifies the download |
