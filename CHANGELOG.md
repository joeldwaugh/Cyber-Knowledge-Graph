# Changelog

All notable changes are recorded here. Format loosely follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Changed
- CI zizmor and the new CI summary job call the shared composite actions in thread-architecture, pinned to a full commit SHA. Issue-sync close comments state the actual close reason. `security-gate.py` now strips repository-root prefixes instead of a hard-coded local scan path.
- CI installs a hashed `requirements.txt` lockfile with `pip --require-hashes`. Dependency versions are unchanged from the versions resolved before locking.
- Wave A prose rename: leftover project-name Atlas becomes Chartthread, the former umbrella name becomes THREAD Architecture, and THREAD spec prose becomes THREAD Run ID. File names, MITRE ATLAS class names, `atlas-jsonl/1`, `ATLAS_*` environment variables, and compatibility aliases are unchanged. Schema `$id` values and wire identifiers are unchanged.
- Documentation now points current Wardthread code at [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward), with the signed-audit helper pinned at [`thread-ward/src/thread_ward/audit_ref.py`](https://github.com/joeldwaugh/thread-ward/blob/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward/audit_ref.py) (`eedbd849e79b7b66c2f9121b83ad69d814d4053c`). Proofthread is [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof). Control Plane contract and THREAD specification links are unchanged. Schema `$id` values, wire identifiers, and verification behaviour are unchanged.
- Live Control Plane links now use [joeldwaugh/thread-architecture](https://github.com/joeldwaugh/thread-architecture). Historical provenance may still name Agentic-AI-Control-Plane. Schema `$id` values, wire identifiers, and verification behaviour are unchanged.
- Live repository links now use [joeldwaugh/thread-chart](https://github.com/joeldwaugh/thread-chart). Schema `$id` values, wire identifiers, and verification behaviour are unchanged.
- Schema `id` moved from `https://atlas-kg.example/schema` to `https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema`. `prefixes.atlas` moved from `https://atlas-kg.example/schema/` to `https://joelwaugh.pages.dev/schemas/thread/v1/chart/schema/`. Readers accept both the previous and canonical values. New output uses the canonical identifier. Signed and stored records are not rewritten. Generated JSON Schema, Pydantic models and packaged schema copies were regenerated from `schema/atlas-schema.yaml`. Closes OI-01.
- Chartthread package move: implementation lives in `src/thread_chart/`. `src/atlas_kg/` is a compatibility alias so old and new imports share module objects. The distribution is `thread-chart`. Old CLIs remain beside `thread-chart-load`, `thread-chart-graph-mcp`, `thread-chart-admin-mcp` and `thread-chart-tool-card`. Existing virtualenvs must uninstall `atlas-kg` first. Schema `id` and `prefixes.atlas` are unchanged. Issue-sync maps `src/atlas_kg/` findings onto `src/thread_chart/` so existing Issues stay attached.
- Findings-to-issues now groups by root cause, uses repository gate severity, stores a stable fingerprint in the issue body, and keeps the lowest-numbered canonical issue. Scorecard moved to its own workflow so publishing can succeed. Language coverage ignores fixture-only linguist hits. Findings-to-issues remains dry-run unless `SECURITY_ISSUES_ENABLED` is `true`. See `docs/security-scanning.md`. Ported from Control Plane PRs #51, #53, and #57.

### Added
- Open-source security scanning ported from Agentic-AI-Control-Plane (now [thread-architecture](https://github.com/joeldwaugh/thread-architecture)) (`a03c03b`): CodeQL, Semgrep, Bandit, OSV-Scanner, pip-audit, dependency review, gitleaks, Trivy filesystem and Terraform config scans, OpenSSF Scorecard, a language-coverage guard, and a findings-to-issues job. The gate blocks only on a new high or critical finding that is not in `security/baseline.json`, or on any verified secret. Medium and low findings are advisory SARIF. Artifacts are kept 90 days. Findings-to-issues ships in dry-run mode and creates no Issues unless the repository variable `SECURITY_ISSUES_ENABLED` is `true`. See `docs/security-scanning.md`.
- Dependabot weekly version updates for pip, GitHub Actions, and Terraform.
- Admin MCP verification of signed `gateway_audit_ref` objects before promote or rollback (closes OI-03 / G9). The server checks the Ed25519 signature with public keys loaded from config, the THREAD workflow ID, the approver, expiry, `decision=allow`, and the RFC 8785 argument hash. A missing or invalid reference denies the write and records an audit event. See `docs/GATEWAY-AUDIT-REF.md` and the Control Plane contract at https://github.com/joeldwaugh/thread-architecture/blob/main/chartthread-audit-ref-contract.md.
- GitHub Actions CI (`.github/workflows/ci.yml`) runs schema and lint checks, unit tests, public-source loader tests, Cosmos DB Linux emulator tests, and an offline zizmor 1.34.0 lint of `.github/workflows` on pull requests, pushes to `main`, and manual dispatch. Each test job writes JUnit XML artifacts (90-day retention) and a job summary with pass, fail and skip counts and the commit SHA. The zizmor job writes JSON and SARIF artifacts and a finding-count summary. `TESTING.md` explains how to verify a claimed result. Published test counts must cite a CI run URL.
- Dual license chosen on 2026-12-20: Apache License 2.0 (`LICENSE-APACHE`) for code and technical files, and CC BY-NC 4.0 (`LICENSE-CC-BY-NC-4.0`) for documentation. The placeholder `LICENSE` is replaced by the dual-license notice (OI-24).
- SIEM augmentation principle in `docs/DESIGN.md` (section 0.1) and `README.md`: the graph augments the SIEM; it does not replace it.
- Coverage status `queryable_at_source` ("not in the SIEM, queryable at the source") and the item summary field `coverage_at_source`. Coverage gaps, exposure blind spots and coverage lines no longer count it as a blind spot.
- `src/atlas_kg/config.py`: query caps, row limit, framework RU budgets, store batch sizes and confidence weights as configurable defaults, loaded from `config/atlas.yaml` or `ATLAS_CONFIG`, environment variables and runtime overrides. Production ceilings stay enforced by default; `mode: eval` lifts them for proofing sweeps. `python -m atlas_kg.config` prints the effective settings. Example file: `config/atlas.example.yaml`.
- Tool card authoring: guide `docs/TOOL-CARD-AUTHORING.md`, and `atlas-tool-card` (`init`, `compile`, `validate`), also `tools/build_tool_card.py`.
- Tests for all three changes.
- `atlas-tool-card validate` prints shelf provenance (pinned hashes and record date) and `validated as of <date>` for each checked shelf, and reports pin drift as pin drift.
- Explicit "Restart required" callouts for configuration changes in `README.md` and `RUNBOOK.md` section 13.

### Changed
- MITRE ATLAS pins updated from `v2026.10` (current) / `v2026.09` (previous) to `v2026.12` (current) / `v2026.11` (previous), matching the retention rule of current plus previous. `v2026.08` stays live under exception E1 because the CoSAI Attack Detection Addendum is pinned to it. Official `dist/v6` files were fetched from `mitre-atlas/atlas-data` and recorded in `sources/fetched.lock.json`. Existing ATLAS ids used in this repository (`AML.T0051` and its sub-techniques) remain present on `v2026.12`. Some CoSAI AD technique ids (`AML.T0024.000`, `AML.T0051.002`, `AML.T0056`, `AML.T0057`) are absent from `v2026.12`, which is why the crosswalk stays on `v2026.08`. `tests/test_loaders_sources.py` now checks publisher counts for `atlas@v2026.12`.
- `sources/fetched.lock.json`: recorded hashes refreshed to the 2026-12-20 downloads for the re-tagged ATT&CK v20.0 bundles (Enterprise, ICS, Mobile) and the OCSF 1.9.0 `schema`, `categories` and `profiles` files, after review. The other 19 recorded files are unchanged (OI-23).

### Fixed
- `SECURITY.md` now matches the public repository: private vulnerability reporting is enabled, and reporters should use GitHub's **Report a vulnerability** button.
- Shelf manifest hashing now uses RFC 8785 JSON Canonicalization Scheme (`rfc8785==0.1.4`). Whole numbers such as `1.0` and `1` hash the same, `-0.0` and `0` hash the same, NaN and Infinity are rejected, and field types are checked against the schema before hashing. Changing the canonicalizer changes existing manifest hashes. This repository has no promoted shelves to rehash.
- `tests/test_loaders_sources.py`: the collection-time check now treats pin drift like missing files, so a drifted local cache no longer stops pytest collection for the whole suite. Covered by `tests/test_sources_have.py`.

### Verified
- Live shelf validation as of 2026-12-20, after the pin refresh: ATT&CK Enterprise v20.0, D3FEND 1.6.0 and OCSF 1.9.0 links in `examples/synthetic/tools-example.json`, the starter card and the guide example were all found on the pinned shelves (0 errors, 0 warnings). See `docs/TOOL-CARD-AUTHORING.md`.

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
