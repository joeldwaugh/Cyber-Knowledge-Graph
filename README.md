# Atlas Knowledge Graph

[![CI](https://github.com/joeldwaugh/Cyber-Knowledge-Graph/actions/workflows/ci.yml/badge.svg)](https://github.com/joeldwaugh/Cyber-Knowledge-Graph/actions/workflows/ci.yml)

*A switchboard directory between AI agents and the tools they can call. Not a data lake.*

This repository is Chartthread in the THREAD Architecture. The public name is **Chartthread**. The Python distribution is `thread-chart`. The import package is `thread_chart`. The previous import package `atlas_kg` remains as a compatibility alias: `atlas_kg.x` and `thread_chart.x` resolve to the same module object. The `atlas-load`, `atlas-graph-mcp`, `atlas-admin-mcp` and `atlas-tool-card` CLIs remain, and `thread-chart-load`, `thread-chart-graph-mcp`, `thread-chart-admin-mcp` and `thread-chart-tool-card` are the new CLIs.

Existing virtualenvs must uninstall `atlas-kg` before installing `thread-chart`.

Related repositories: Holdthread architecture and shared contracts stay in
[joeldwaugh/Agentic-AI-Control-Plane](https://github.com/joeldwaugh/Agentic-AI-Control-Plane).
Current Wardthread code lives in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward);
the signed-audit helper is
[`thread-ward/src/thread_ward/audit_ref.py`](https://github.com/joeldwaugh/thread-ward/blob/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward/audit_ref.py)
at `eedbd849e79b7b66c2f9121b83ad69d814d4053c`. Proofthread lives in
[joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof).

Atlas is a knowledge graph for security and operations agents. Agents that use MCP tools (SIEM,
EDR, ticketing, cloud APIs) have a problem: the tools speak many different vocabularies, and the
agent does not know which tool can answer a question, how to ask it, or how sure anyone is of
the answer. Atlas sits **between the agents and the MCP tools** as a translation layer:

- It answers *"how would we see technique T1059, and which tool tells us?"* by walking public
  framework data (ATT&CK, ATLAS, D3FEND, OCSF, OpenTelemetry, NIST 800-53, CoSAI) down to the
  tool cards that can supply the signal.
- It answers *"what is exposed to the internet?"*, *"what breaks if this server dies?"* and *"what
  could this change hurt?"* from a map of your own estate.

In both cases the graph says **what is connected to what, and which tool or system of record
holds the live truth**. The live data stays in those systems. Atlas holds identity,
relationships and pointers, never a copy of your logs or inventories, so it is not a data lake.

Every estate fact carries valid time, provenance, a confidence band (and the reasons for it), and
telemetry coverage, so "no sign-ins seen" is never confused with "we are not collecting
sign-ins". Low confidence is shown, never hidden.

**Atlas augments your SIEM; it does not replace it.** It helps funnel the relevant logs into the
SIEM, and it keeps pointers to the systems of record for telemetry that is left outside the SIEM to
control cost. Coverage status `queryable_at_source` means "not in the SIEM, but queryable at the
source", so agents do not treat cost-tiered telemetry as a blind spot (see
[docs/DESIGN.md](docs/DESIGN.md) section 0.1).

> **Status: first cut.** It is built and tested against an in-memory stand-in for Azure Cosmos DB.
> It has **not** been deployed or run against a real account. See [OPEN-ITEMS.md](OPEN-ITEMS.md).
> License: Apache-2.0 for code and technical files, CC BY-NC 4.0 for documentation (see [LICENSE](LICENSE)).

## The four tiers

| Tier | What it holds | Who writes it |
|---|---|---|
| **T0 Frameworks** | Public reference books, versioned, one locked "shelf" per version (ATT&CK, ATLAS, D3FEND, OCSF, NIST 800-53 / OSCAL, OpenTelemetry semantic conventions, CoSAI) | Loaders, from the publishers' official files |
| **T1 Crosswalks** | Mappings between frameworks, each recording who made it and how strong the match is (`publisher`, `cosai`, `third_party`, `org_overlay`, `proposed`) | Loaders, plus organization-authored overlays |
| **T2 Tool registry** | Tool cards: how to ask a tool, what it emits, what license it needs. A card **points to** your MCP gateway for permission and never stores credentials or access lists | Tool sync |
| **T3 Estate** | Assets, services, dependencies, identities and exposure, each with a pointer to its system of record | Estate sync, inside your own environment |

Reads are served by a **read-only MCP server** with hop, fan-out, row and cost caps. These caps are
configurable defaults with production ceilings (see "Changing query caps and tuning defaults"). A second
**admin MCP server** can only promote or roll back a framework version, and only with an approval
that someone else (not the person who staged the change) has given. Before either write, it
verifies the gateway's signed `gateway_audit_ref` (signature, workflow ID, approver, expiry and
argument hash). A missing or invalid reference is refused. See
[docs/GATEWAY-AUDIT-REF.md](docs/GATEWAY-AUDIT-REF.md).

## What is in the repository

| Path | What |
|---|---|
| `schema/atlas-schema.yaml` | **LinkML schema: the single source of truth.** Tiers, identity sub-domain, edge labels with mirror rules, confidence, telemetry coverage, derived shortcut edges |
| `generated/` | JSON Schema (closed), Pydantic models, mirror rules and class map, generated from the schema (`tools/gen_artifacts.py`; `--check` fails if stale) |
| `src/thread_chart/loaders/` | Public framework loaders (Python 3.13, `azure-cosmos`, `DefaultAzureCredential`). `loaders/atlas.py` loads MITRE ATLAS data |
| `src/atlas_kg/` | Compatibility alias package; same module objects as `thread_chart` |
| `src/thread_chart/shelf.py`, `promote.py` | Shelf lock, idempotent staging, transactional promotion with an ETag check, rollback, separation of duties |
| `src/thread_chart/mirror.py` | Mirror job: derived reverse and shortcut edges over the change feed |
| `src/thread_chart/confidence.py` | Confidence score and band (model `conf@1.0`, placeholder weights) |
| `src/thread_chart/config.py` | Query caps and tuning values as configurable defaults, with production ceilings (`python -m thread_chart.config` prints the effective settings) |
| `config/atlas.example.yaml` | Example configuration file; copy to `config/atlas.yaml` to change defaults |
| `src/thread_chart/tool_card_builder.py` | `thread-chart-tool-card` (also `atlas-tool-card`): starter, compile and validate tool cards (guide: `docs/TOOL-CARD-AUTHORING.md`) |
| `src/thread_chart/templates/` | **Templates only:** estate sync, tool cards, coverage job. Real source adapters are yours to build |
| `src/thread_chart/traverse.py`, `mcp_server.py` | Read-only MCP server: exposure, blast radius, change review, identity reach, coverage gaps, framework questions |
| `src/thread_chart/admin_mcp.py` | Promote and roll back only; verifies a signed gateway audit reference |
| `src/thread_chart/audit_ref.py` | Ed25519 verification of `gateway_audit_ref` (OI-03 / G9) |
| `docs/GATEWAY-AUDIT-REF.md` | Plain-English and practitioner notes on that check |
| `src/thread_chart/export.py` | Neutral JSONL export plus SHA-256 manifest (snapshots, exit path) |
| `infra/terraform/` | One region: Cosmos DB for NoSQL (key auth off, public access off, continuous backup), Entra data-plane RBAC, diagnostics, optional private endpoint, managed identities, WORM snapshot storage |
| `examples/synthetic/` | Synthetic estate and tool documents (`ci:example:*`, `203.0.113.0/24` addresses). Every file is marked SYNTHETIC |
| `sources/` | Official source pins (`sources.lock.yaml`) and the hashes seen at download (`fetched.lock.json`) |
| `tests/` | Pytest suite; runs against an in-memory Cosmos stand-in, optionally against the emulator or a test account |
| `TESTING.md` | How CI records test results, and how to verify a claimed count from a run URL, job summary and artifacts |
| `docs/security-scanning.md` | Security scanners, the high/critical gate, baseline triage, and how to verify a claimed finding count |
| `docs/DESIGN.md` | The design reference (section numbers match `DESIGN x.y` comments in the code) |
| `docs/TELEMETRY-LICENSING.md` | How license state is recorded in coverage |
| `RUNBOOK.md` | Deploy, load, verify, promote, roll back, mirror, export, emulator tests |
| `OPEN-ITEMS.md` | What is not finished, who owns it, what closes it |
| `THIRD-PARTY-NOTICES.md` | Licenses of the public data this project downloads |

## Quick start (any workstation; public data only)

```bash
uv venv --python 3.13 && source .venv/bin/activate
# Existing virtualenvs must uninstall atlas-kg first:
# uv pip uninstall atlas-kg
uv pip install -e '.[dev]'
python tools/gen_artifacts.py --check        # generated files match the schema
pytest -m "not sources and not cosmos"       # in-memory tests (fast)
python tools/fetch_sources.py                # download pinned public framework files (about 213 MB)
pytest -m sources                            # loader tests against the real files
thread-chart-load build all --out out && thread-chart-load verify --out out
```

Or run `tools/fetch_and_verify.sh` for the fetch, build and verify steps in one go.

## Test results

If we claim a test result, we need to be able to back it up. Published test counts must cite a CI run URL.

GitHub Actions runs the schema checks, unit tests, public-source loader tests, Cosmos emulator tests, and an offline zizmor lint of the workflows on every pull request and on every push to `main`. Each test job stores JUnit XML for 90 days and writes a summary with pass, fail and skip counts and the commit SHA. The zizmor job stores JSON and SARIF for 90 days and writes the finding counts in its summary.

A separate security-scan workflow runs CodeQL, Semgrep, Bandit, dependency scanners, gitleaks, Trivy (including Terraform config), and Scorecard. It stores each tool's report for 90 days. Published finding counts must cite that run URL. See [docs/security-scanning.md](docs/security-scanning.md).

To verify a claim:

1. Open the cited run URL.
2. Check the commit SHA on the run and in each job summary.
3. Read the job summary counts.
4. Download the artifacts (`junit-schema-and-lint`, `junit-unit-tests`, `junit-sources-tests`, `junit-cosmos-emulator`, `zizmor-results`) and confirm they match.

Details are in [TESTING.md](TESTING.md).

### Downloaded data is not in the repository

The public framework files are **not committed**. They are about 213 MB and the publishers
update them. `tools/fetch_sources.py` downloads them from the official URLs pinned in
`sources/sources.lock.yaml` into `.cache/sources/` (git-ignored) and records a SHA-256 for each
in `sources/fetched.lock.json`. A loader refuses a file whose hash has changed (pin drift), so a
new download is always a reviewed change. `atlas-load build` writes its output under `out/`
(also git-ignored). Both can be rebuilt at any time. Licenses of the downloaded data are in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

### Framework versions (official publisher sources only)

| Shelf | Version | Source |
|---|---|---|
| ATT&CK Enterprise / ICS / Mobile | v20.0 (current), v19.2 (previous) | https://github.com/mitre-attack/attack-stix-data |
| MITRE ATLAS | v2026.12 (current), v2026.11, v2026.08 (kept live because a CoSAI addendum is pinned to it) | https://github.com/mitre-atlas/atlas-data (`dist/v6`) |
| MITRE D3FEND | 1.6.0 (ontology + full mappings) | https://d3fend.mitre.org/ontologies/d3fend/1.6.0/ |
| OCSF | 1.9.0 | https://schema.ocsf.io/1.9.0/ |
| NIST SP 800-53 | Rev 5.2.0, OSCAL 1.2.3 (catalog + LOW / MODERATE / HIGH / PRIVACY baselines) | https://github.com/usnistgov/oscal-content |
| OpenTelemetry semantic conventions | v1.44.0 core, GenAI at pinned commit `e07f4eb` | https://github.com/open-telemetry/semantic-conventions , https://github.com/open-telemetry/semantic-conventions-genai |
| CoSAI RFC (Attack Detection Addendum) | 0.6 YAML at pinned commit `1d4af89` | https://github.com/cosai-oasis/ws2-defenders |
| CoSAI Risk Map | pinned commit `37e7bed` | https://github.com/cosai-oasis/secure-ai-tooling |

Cosmos deployment, staging, promotion and the mirror job are in [RUNBOOK.md](RUNBOOK.md).

## Design in one paragraph

Each vertex and each edge is one JSON document. Edges live in the source vertex's partition, and
derived mirrors live in the target's partition, so every traversal hop is a single-partition
query. Framework content is held in versioned **shelves** (`pk = <framework>@<version>`). A shelf
is locked when it is promoted, and the "current" pointer moves in one transactional batch with an
ETag check. Estate and tool facts carry valid time, provenance, confidence and telemetry coverage.
The MCP servers are read-only, except the admin server, which can only promote or roll back with
an approval card. Everything is generated from, or checked against, the LinkML schema. The longer
version is in [docs/DESIGN.md](docs/DESIGN.md).

## Safety rules the code enforces

- No account keys: local auth is off on the Cosmos account; every workload uses its own managed identity.
- Credentials are never stored by design: tool cards hold pointers to your gateway and vault, and the schema marks credential-adjacent fields `secret_free`.
- The repository holds **only public framework data and clearly labelled synthetic examples**. Real asset inventories, tool data and credentials are loaded only inside the deploying organization's environment.
- The example sync adapter refuses any file without the SYNTHETIC notice.
- The admin MCP server verifies a signed `gateway_audit_ref` before promote or rollback, and fails closed if the reference is missing or invalid.

## Changing query caps and tuning defaults

All query caps and tuning numbers live in `src/thread_chart/config.py` as **configurable defaults**.
Built-in values are the ones the code always used: `max_hops` 4 (ceiling 6), `max_visits` 300,
`max_fanout` 200, `ru_budget` 3000, time limit 10 s, `max_rows` 200, plus per-template values and
the confidence weights.

Settings are read in this order; later ones win:

1. built-in defaults;
2. a config file: `ATLAS_CONFIG=<path>`, or `config/atlas.yaml` in the working directory;
3. environment variables, for example `ATLAS_MAX_HOPS=5` or `ATLAS_CEILING_MAX_HOPS=8`;
4. values passed at runtime (`Limits(...)`, MCP tool arguments, `atlas_kg.config.configure({...})`).

- **Defaults** are what a query uses when the caller does not ask.
- **Ceilings** are the most a caller may ask for. In **production** mode (the default) requests are
  clamped to them.
- **Eval mode** (`ATLAS_MODE=eval`) is for proofing and evaluation. It lifts the production ceilings
  so testers can sweep `max_hops` like a temperature setting, including above 6. Its own, much higher
  `eval_ceilings` remain as a safety stop.

```bash
cp config/atlas.example.yaml config/atlas.yaml     # then edit
python -m thread_chart.config                      # show the effective settings
ATLAS_MODE=eval ATLAS_MAX_HOPS=8 python -m thread_chart.config
```

[RUNBOOK.md](RUNBOOK.md) section 13 lists every setting and environment variable.

> **Restart required.** A running process reads its configuration once and keeps it. After you change
> `config/atlas.yaml`, the file named by `ATLAS_CONFIG`, or any `ATLAS_*` setting, restart the MCP server
> (or any other running Atlas process) before the change takes effect.

## Building tool cards

See [docs/TOOL-CARD-AUTHORING.md](docs/TOOL-CARD-AUTHORING.md) for a step-by-step guide and an
annotated example. In short:

```bash
thread-chart-tool-card init --out my-card.yaml        # starter YAML
thread-chart-tool-card validate my-card.yaml          # schema, rules, no secrets, pinned shelf ids
thread-chart-tool-card compile my-card.yaml --out my-card.json
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).
