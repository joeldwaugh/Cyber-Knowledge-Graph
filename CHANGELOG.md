# Changelog

All notable changes are recorded here. Format loosely follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

- Nothing yet.

## [0.1.0] - first shareable cut

### Added
- LinkML schema (tiers T0-T3, identity sub-domain, confidence, telemetry coverage, mirror rules) and generated JSON Schema, Pydantic models, class map and Cosmos index policies.
- Public framework loaders: ATT&CK (Enterprise, ICS, Mobile), ATLAS, D3FEND, OCSF, NIST 800-53 (OSCAL), OpenTelemetry semantic conventions, CoSAI RFC and Risk Map.
- Shelf lock, staging, transactional promotion and rollback with separation of duties; mirror job; neutral JSONL export with manifest.
- Read-only graph MCP server and admin MCP server (promote and roll back only).
- Estate sync, tool-card and coverage-job templates with synthetic examples.
- Terraform for Azure Cosmos DB for NoSQL (single region, Entra RBAC, diagnostics, WORM snapshots).
- `RUNBOOK.md`, `OPEN-ITEMS.md`, `docs/DESIGN.md`, `docs/TELEMETRY-LICENSING.md`.
- Repository scaffolding: `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE` placeholder, `THIRD-PARTY-NOTICES.md`, issue templates, `tools/fetch_and_verify.sh`.

### Changed (compared with the internal hand-off package this was derived from)
- Organization-specific names removed. The approval gateway is now generically "the MCP gateway".
  Identifiers were renamed to generic ones: the `gateway_audit_ref`, `gateway_tool_ref` and
  `gateway_server_ref` fields, the authority value `org_overlay` (and approval class
  `t1.org_overlay`), and the crosswalk id `xw:org-d3-ocsf@1`. Generated files were rebuilt from the schema.
- `docs/TELEMETRY-LICENSING.md` rewritten as generic guidance.
- `OPEN-ITEMS.md` rewritten with generic owners and new items OI-23 to OI-26.
- Code comments that cited internal plan sections now cite `docs/DESIGN.md` (`DESIGN x.y`).

### Fixed
- `tools/gen_artifacts.py` now writes a repo-relative schema path into `generated/atlas_models.py`.
  Before, the generator embedded the absolute path of the checkout, so `gen_artifacts.py --check`
  (and the test that runs it) failed in any directory other than the original one.

### Known issues
- See `OPEN-ITEMS.md`, in particular OI-23 (pin drift seen on ATT&CK v20.0 and OCSF 1.9.0 downloads).
