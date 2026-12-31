# Chartthread knowledge graph: design reference

> **Status.** This is the design document the code in this repository was built from. Section
> numbers are kept stable, because code comments refer to them as `DESIGN 2.5` and so on.
> It is a neutral edition: it describes the design for any organization. Whoever deploys it
> replaces "the organization" with their own environment, and "build owner" with their own
> accountable person.
>
> Material that depended on one organization's internal documents (the origin table in 2.8, the
> roadmap, the open questions and the verification logs) is not included. Where text mentions
> *Phase 1*, it means the first build: read-only framework tiers, tool cards, and the estate
> model with confidence and coverage. Items marked **[check]** or **ESTIMATE** were not
> confirmed from a primary source and must be verified before relying on them.
>
> Section 6 (what runs where) is rewritten in this edition; see the end of this file.

## 0. The idea in one paragraph

The graph is a **switchboard directory plus a map of the estate**, not a data warehouse. Two kinds of question run on it:
- **"Translation" questions** use the public framework tiers. Example: "how would we see technique T1059, and which tool tells us?"
- **"Estate" questions** use the organization's own map. Examples: "what is exposed to the internet?", "what breaks if this server dies?", "what could this change hurt?"

In both cases the graph says **what is connected to what, and which tool or system of record holds the live truth**. The live data stays in those systems.

The design rules:
1. **Reference books (T0)** are read-only and versioned, with one shelf per version.
2. **Mappings (T1)** say who made them and how strong the match is.
3. **Tool cards (T2)** say how to ask a tool, and point to the MCP gateway for permission.
4. **The estate (T3)** is a map with pointers to the system of record for every item.
5. **Portability:** the **schema** is the portable asset. It lives in one store-neutral spec file that everything else is generated from (§3.7). Queries are short Python templates in the read-only MCP server (hop-by-hop NoSQL queries, §5). Each has a plain-English intent and expected answers, and they are treated as replaceable: a move to another store means rewriting them, not the schema.
6. **Confidence:** every estate fact says how sure we are and why (§2.9). Low confidence is shown, never hidden.

### 0.1 The graph augments the SIEM; it does not replace it

The graph is **not** meant to replace a traditional SIEM. It **augments** the SIEM in two ways:

- **Funneling relevant logs into the SIEM.** The graph knows which tool or system holds which signal,
  and which techniques and controls depend on it. That helps decide which logs are worth sending to
  the SIEM, and it points analysts and agents to the SIEM when the data is there.
- **Using telemetry that stays outside the SIEM.** Much telemetry is deliberately left out of the SIEM
  because ingesting and keeping it there costs money. That data often still exists in the source
  system (the tool, platform or log store that produced it). The graph keeps a **pointer to that
  system of record** and to the tool card that can query it, so agents can go to the source instead
  of treating the data as missing.

For this reason telemetry coverage has a status, `queryable_at_source`, that means "not in the SIEM,
but queryable at the source". It is visibility, not a blind spot (§2.12). The SIEM stays the place
for correlation, alerting and retention; the graph is the directory that tells agents where to look.

---

## 1. Tier model

### 1.1 T0: Frameworks (versioned, locked)

| Framework | Phase | What we load | Pin (newest) / previous live | Notes |
|---|---|---|---|---|
| **CoSAI Telemetry RFC v0.6 + AD + XM** | 1 | 7 steps, 101 fields (52/33/16), 61 corpus attacks, 53 patterns, field dependencies | `cosai-rfc@0.6`, loaded **from `telemetry/build-telemetry/data/*.yaml`** (AD intro says the documents are generated from that data) | IDs never reused (the repository README) |
| **CoSAI Risk Map** | 1 | Components, risks, controls | `secure-ai-tooling` develop `37e7bed` (`risk-map` YAML files) | RFC §6 "Emitted by" uses its IDs. |
| **OpenTelemetry GenAI + core semconv** | 1 | Attributes, operations/spans, metrics, events | GenAI `e07f4eb`, core v1.44.0 (XM "The pins") **[check for newer at load]** | |
| **OCSF** | 1 | Categories, classes, objects, attributes, profiles, enum values | 1.9.0 (XM "The pins") **[check for newer at load]** | |
| **MITRE ATT&CK: Enterprise, ICS, Mobile** | 1 | Tactics, techniques, sub-techniques, mitigations, data components and detection objects; groups/software/campaigns optional | **v20.0** (Oct 13, 2026) / v19.2 [W9] | ICS matters for operational technology (OT) environments. The v20 release covers all three domains [W9]. |
| **MITRE ATLAS** | 1 | Tactics, techniques, case studies, mitigations | Newest at load / previous, **plus `v2026.08` kept live** because AD §3.6 is pinned to it (exception E1) | AD §3.5: ATLAS is canonical |
| **MITRE D3FEND** | 1 | Tactics, defensive techniques, digital artifacts, offensive-technique links, inferred mappings | **1.6.0** (Aug 31, 2026) / previous [W10]. Files: `d3fend.json` (JSON-LD), `d3fend-full-mappings.json` [W10] | The reference design (§2.1) |
| **Name-only stubs:** AITF, ODIS, OWASP AOS, NIST CSF 2.0, AI RMF 1.0, ISO/IEC 42001 | 1 | Only the construct names and sections XM cites | XM "The pins" | |
| **NIST SP 800-53 Rev. 5 + baselines** | A&A phase (can load early) | Controls and enhancements (1,196 items in 20 families, withdrawn ones included), parameters, statements, guidance, **800-53A assessment objectives and methods** (they ship in the same catalog file), and the Low / Moderate / High / Privacy baselines | **Release 5.2.0** (Aug 27, 2025). Loaded **from NIST's OSCAL JSON**: catalog version 5.2.0, OSCAL 1.2.3, file modified Oct 22, 2026, plus the four baseline profiles [W20][W5] | Needed by A&A and change review. OSCAL is only the file format here (see the OSCAL note below). |
| **DoD CSRA** | Later | Reference elements | **[format TBD]** | |

**OSCAL: a format, not a tier.** Does OSCAL need to be loaded into the graph? Short answer: its *content* does, its *schema* does not.
- **T0:** NIST publishes 800-53 and its baselines as OSCAL catalog and profile files. The loader reads those files and creates `NistControl`, `NistParameter`, `NistBaseline` and `NistAssessmentObjective` vertices. OSCAL is the input format, like YAML is for the CoSAI RFC.
- **T3 (A&A, later):** SSPs, component definitions, assessment results and POA&Ms are OSCAL documents that the organization owns. An importer reads them and creates the A&A items in §2.7, linked by OSCAL UUID to the estate. The documents themselves stay in their repository or GRC tool.
- **T1:** OSCAL 1.2's Control Mapping model is used as the *shape* for crosswalks (IR 8477 relations, provenance), and crosswalks can be exported as OSCAL mapping files.
- **Not loaded:** OSCAL's own metaschema (the definitions of "catalog", "SSP" and so on). It is not a framework and has no tier. The OSCAL version is recorded on each load (`source_format=oscal@1.2.3`) so files can be re-read later.

**Retention rule, in plain words:** for every framework, two versions are live (current and previous). Older ones get `status=archived`. They stay in the graph but are hidden from every standard query, and a snapshot is exported for safekeeping. Nothing is deleted.

Exceptions, each with its reason:
- **E1.** A version that a *live* crosswalk is pinned to stays live as long as that crosswalk does. Otherwise the crosswalk points at a hidden shelf. Example: ATLAS `v2026.08` for AD §3.6, OCSF 1.9.0 for XM.
- **E2.** The NIST 800-53 release that an *active* SSP was authorized against stays live while that SSP is active. A&A evidence must match the baseline it was judged against.

The estate tier (T3) is not versioned this way. It is time-stamped instead (§2.5).

### 1.2 T1: Crosswalks

Each mapping records its **authority**: `publisher`, `cosai`, `third_party` (a credible outside mapping that is not the framework's own publisher, e.g. MITRE CTID or SigmaHQ), `org_overlay` or `proposed`. Basis: OSCAL mapping provenance [W6], and keeping agent-proposed content apart from trusted content, which guards against memory and context poisoning (OWASP Agentic ASI06 [W34]). The idea first came from AppD.

**The relationship vocabulary.** Each mapping says *how* two things relate, using NIST IR 8477's set-theory relations. OSCAL 1.2's Control Mapping model uses the same terms:
- `equivalent-to`, `equal-to`, `subset-of`, `superset-of`, `intersects-with`, `no-relationship`

Each mapping also records `method` (`human`, `automation` or `hybrid`), `confidence`, a rationale and gaps [W6]. These are current published practice for crosswalks, instead of a vocabulary we invented.

**XM mapping types (every type found in XM):**

| # | Type | XM section | Graph form |
|---|---|---|---|
| XM-1 | Pin (publication version, verified on) | "The pins"; §x.1 | `CrosswalkSet -pinned_to-> FrameworkVersion` |
| XM-2 | Correspondence with coverage: `covered`, `partial`, `none`, `out of scope` | "How this addendum is organized" item 2; §1.2, §2.2, §3.2, §5.2 | `Correspondence` vertex (404 in `BT/data/mapping.yaml`) + `carried_by` edges |
| XM-2a | Construct kinds: OCSF class / object / attribute / profile / enum; OTel attribute / span / metric / event; AITF attribute; ODIS field + section | §1.2, §2.1–2.2, §3.2, §5.2 | Construct labels in T0 |
| XM-3 | Gap | §1.3, §2.3, §3.3, §4.3 | `gap` property; section-level `Note` |
| XM-4 | Ask (open / proposed, tracking, closes N instances, proposes constructs) | Summary; §1.4, §2.4 (66 asks) | `Ask`, `closed_by`, `proposes` → `ProposedConstruct` |
| XM-4a | Ask sequencing and emission/consumption pairing | Intro bullets; §1.4; §3.4 | `paired_with`, `sequence` |
| XM-5 | Contributes (publication is the source of a field) | §1.5, §2.5, §4.5 | `contributes` |
| XM-6 | Divergence / open item | §1.6, §2.6, §4.6 | `Note` |
| XM-7 | OTel signal selection (span attr / event / verbatim log / metric) | §2.7 | `emit_as` |
| XM-8 | AOS prose pillar correspondence | §4.2 | `Correspondence` with `method=human` |
| XM-9 | ODIS out of telemetry scope, with exceptions | §5.3 | coverage `out_of_scope` + reason |
| XM-10 | Governance evidence (CSF DE.CM / DE.AE / RS.MA / RS.AN / PR.AA / ID.AM; AI RMF; ISO A.6.2.8) | §6.2 | `evidences` |
| XM-11 | Bridge / binding placement (AITF on OCSF 6003 / 6005 / 2004 / 3002; ATLAS on Detection Finding `attacks[]`) | §1.5, §3.4 | `binds_to` |

**Other mapping types (unchanged):**
- attack→field `instance` / `analogical` (501 edges; attack YAMLs)
- field→field `required_to_read` (RFC §4.7)
- field→component `emitted_by` and field→control (196; `BT/data/mapping.yaml`)
- attack→risk / component (AD §3)
- attack→ATLAS (AD §3.6); `AT10xx` alias→ATLAS (AD §3.5)
- pattern→field and pattern→attack (AD §2)
- `same_incident_as`; ATLAS retired→replacement (`risk-map` YAML files)
- AITF event→OCSF class (AITF-XW §1); AITF event→compliance (AITF-CM)
- D3FEND technique↔artifact↔ATT&CK (publisher, `d3fend-full-mappings.json` [W10]); ATLAS→ATT&CK (publisher)

**Organization ATT&CK→OCSF crosswalk.** This is a `org_overlay` CrosswalkSet that the organization authors and the build owner approves. It uses the IR 8477 relations above. The natural join is ATT&CK's detection model (v18 onward, confirmed for v20 [W9][W21]): each technique has a **detection strategy**, which holds platform-specific **analytics**, which point to **data components** with named **log sources**. The organization maps data components and log sources to OCSF classes and attributes, and can map analytics to the OCSF fields they read. ICS detection strategies in v20 also carry platform and asset context [W9]. It is built and approved like any T0/T1 change (§2.6).

**Is there a published ATT&CK→OCSF crosswalk to reuse? (researched Oct 29, 2026)** No complete one was found from MITRE, OCSF or another credible party. What exists:
- **MITRE ATT&CK** publishes log sources per analytic, using native names (e.g. Windows event channels), not OCSF [W21].
- **OCSF** carries ATT&CK *tags* on events and findings (the `attack` object: tactic, technique, sub-technique) [W38]. That labels a record; it isn't a mapping of ATT&CK detection data to OCSF classes.
- **MITRE CTID, Sensor Mappings to ATT&CK (SMAP)** maps concrete sensors and events (e.g. Sysmon, Windows, Linux audit) to ATT&CK data sources and components [W39]. It is credible, but it was built on ATT&CK v13.1 and uses the data-source layer that v18 deprecated, and it does not target OCSF.
- **SigmaHQ `pySigma-pipeline-ocsf`** maps Sigma log-source categories (process_creation, dns_query, network_connection, registry_set …) to OCSF classes [W40]. It is community-maintained and marked pre-release. Since Sigma rules carry ATT&CK tags, it gives an indirect technique → OCSF class path.
- Vendor and LLM-generated mappings exist (e.g. Sigma converters for specific data lakes). They are not credible authorities, so they are not used.

**Recommendation:** reuse SMAP (sensor → data component) and the Sigma → OCSF table (log source → OCSF class) as **seed inputs** with `authority=third_party` and `method=hybrid`. The organization then authors the actual `org_overlay` crosswalk from v20 data components and log sources to OCSF classes and attributes. The build owner approves it as usual. Re-check for an official mapping at each ATT&CK and OCSF release. Contributing the result upstream is a decision for the build owner.

**OCSF targets for identity and activity telemetry (checked Oct 29, 2026 against OCSF 1.9.0, the newest release, at schema.ocsf.io [W42]).** These classes become explicit `emits` targets on tool cards (§1.3.1) and join points for crosswalks:

| OCSF class (exact name) | `class_uid` | OCSF category | Used for |
|---|---|---|---|
| Authentication | 3002 | Identity & Access Management | Sign-ins (Entra, AD, OCI identity domains) |
| Account Change | 3001 | Identity & Access Management | Create / disable / password / MFA changes |
| Group Management | 3006 | Identity & Access Management | Membership changes |
| Entity Management | 3004 | Identity & Access Management | Changes to managed objects (e.g. app registrations, policies) |
| API Activity | 6003 | Application Activity | Cloud control-plane and SaaS API calls (ARM, OCI Audit, Graph) |
| Email Activity | 4009 | **Network Activity** (not IAM) | Mail flow / message events |
| Detection Finding | 2004 | Findings | Alerts from XDR, Defender for Cloud, Cloud Guard, Sentinel |
| *Proposed:* User Access Management | 3005 | Identity & Access Management | Privilege grants / revokes |
| *Proposed:* Role Management | 3008 | Identity & Access Management | Role assignments, including PIM activations |
| *Proposed:* Authorize Session | 3003 | Identity & Access Management | Privileges attached to a session |

The OCSF version is pinned per load, like any T0 framework (`ocsf@1.9.0`). The table is regenerated from the loaded shelf, not typed by hand.

**ASIM → OCSF crosswalk.** Microsoft Sentinel normalizes data with **ASIM** schemas (e.g. Authentication, AuditEvent, UserManagement, NetworkSession, ProcessEvent) [W45]. The organization keeps a `org_overlay` CrosswalkSet `xw:org-asim-ocsf@1` that maps ASIM schemas and fields to OCSF classes and attributes, using IR 8477 relations. Examples: ASIM Authentication → OCSF 3002 `equivalent-to`; ASIM UserManagement → 3001 / 3006 / 3005 `intersects-with`; ASIM AuditEvent → 6003 `intersects-with`. It is built and approved like the ATT&CK → OCSF overlay (§2.6). ASIM schema and field names are loaded as a small T0 shelf (`asim@<published date>`) from Microsoft's ASIM schema pages [W45], so the crosswalk has pinned targets on both sides. A tool card says which normalization its data arrives in, and the crosswalk tells an agent how to read it in OCSF terms.

### 1.3 T2: Tool registry (tool cards point to the MCP gateway)

One `Tool` vertex per MCP tool, under its `McpServer`.

What the card holds:
- **Description:** `answers`, `call_template` (JSON string), `primitive`, `definition_digest` (mirrors RFC §6.3's *Tool Definition Digest*, so drift can be spotted), `status`, `owner_ref`.
- **Permission pointers:** `gateway_tool_ref` and `gateway_server_ref` are pointers only. `requires_approval_hint` is a hint, not a rule.

Rules:
- The card **never** stores the MCP gateway access lists, approval levels or read-only switches. The MCP gateway decides those per server and per tool, and agents ask the MCP gateway before acting.
- Credentials never appear. They stay in the MCP gateway's vault.

Edges:
- `emits` (→ OCSF class / RFC field)
- `detects` (→ technique; `how`, `query_ref`)
- `implements` (→ D3FEND technique)
- `covers` (→ AssetType or zone)
- **new:** `observes` (→ estate items it can report on) and `is_sor_for` (→ `SystemOfRecord`)

Real tool data loads only inside your organization.

### 1.3.1 Telemetry API tool cards

**What changes on a card.** Telemetry sources get a card like any tool, plus these **public-fact fields**. They describe the product, never the organization's setup:
- `card_kind`: `data_source`, `gateway` (an MCP server in front of other data) or `pipeline` (moves data, e.g. Connector Hub, continuous export);
- `license_required`: the plan or SKU that unlocks the data;
- `retention_native`: how far back the source itself keeps data;
- `typical_latency`;
- `normalization`: `native`, `asim` or `ocsf`, plus `ocsf_targets` (class UIDs, §1.2);
- `cloud_availability`: commercial / GCC / GCC High / DoD, as published;
- `mcp_coverage`: which MCP server exposes it, or `none`;
- `facts_checked_at` and `facts_source` (URL).

**Organization-only facts** (is it licensed, onboarded, connected; the real workspace or tenant) are set **inside your organization** by the T2 sync, never here. They feed the coverage model (§2.12). Permission still comes from the MCP gateway.

**The 13 cards (public facts, checked Oct 29, 2026; [check] = not confirmed from a primary page):**

| Card | Kind | License / plan | Native retention | Typical latency | Normalization → OCSF | MCP coverage |
|---|---|---|---|---|---|---|
| Azure Resource Graph (resources, `resourcechanges`) | data_source | No extra plan | Current state; **changes 14 days** [W43] | Changes "in less than five minutes" [W43] | native → 6003 (changes) | Azure MCP Server 2.0 (exact ARG tool [check]) |
| Defender for Cloud continuous export | pipeline | Recommendations: free Foundational CSPM; alerts need Defender plans | Whatever the target keeps (Log Analytics / Event Hubs) [W44] | Streaming or scheduled snapshots [check] | native → 2004 | none (Sentinel MCP if routed to Sentinel) |
| Defender CSPM attack paths / cloud security explorer | data_source | **Paid Defender CSPM** plus agentless scanning or Defender for Servers VA [W44] | Current graph | Up to 24 h for new results [W44] | native → 2004 | none confirmed (Sentinel MCP graph tools, preview, cover the exposure graph [W46]) |
| Entra sign-in and audit logs | data_source | **Free: 7 days; P1/P2: 30 days** [W47]. Graph sign-in API needs P1/P2 | 7 / 30 days (longer only if exported) | Minutes; no published SLA; `signInActivity` up to 24 h; first route to Log Analytics up to 3 days [W47] | native → ASIM Authentication → 3002, 3001, 3006, 3008 | Microsoft MCP Server for Enterprise (preview, directory scope [check] for logs); Sentinel MCP if ingested |
| Purview Audit / Office 365 Management Activity API | data_source | Audit (Standard) for all; Audit (Premium) with E5 / add-on | **180 days** standard; 1 year default for Exchange / SharePoint / OneDrive / Entra records under Premium; up to 10 years with add-on [W48] | Core services typically **60–90 min**; API content kept 7 days; first blobs up to 12 h after subscribing [W48] | native → ASIM AuditEvent → 6003, 4009 | none (Microsoft says M365 APIs go to Agent 365 [W49]) |
| Defender XDR advanced hunting + streaming API | data_source + pipeline | Defender XDR workloads (e.g. Defender for Endpoint P2 / E5) [check] | **30 days** native in advanced hunting [W50]; streaming to Event Hubs / Storage for longer | Near real time for streaming [check] | native XDR tables → ASIM → 3002, 2004, etc. | Sentinel MCP (if the data is in the Sentinel data lake) [check] |
| Microsoft Sentinel (incl. data lake) | data_source | Sentinel ingestion / data-lake billing | Analytics tier up to 2 years; **data lake up to 12 years** [W45] | Minutes (source-dependent) | **ASIM** → via `xw:org-asim-ocsf@1` | **Sentinel MCP server** (GA Nov 18, 2025; needs data lake; graph tools preview; Security Reader or above) [W46] |
| Microsoft Graph via **Microsoft MCP Server for Enterprise** | gateway | No extra license, but data licenses apply (e.g. P2 / ID Governance for PIM) | n/a | Live directory reads; 100 calls / min / user | native | Itself. **Preview; global cloud only, not US Gov L4 (GCC High) or L5 (DoD)**; delegated (user) access only; read-only Entra scenarios [W49] |
| **Azure MCP Server 2.0** | gateway | Open source; no license | n/a | Live | native | Itself. **GA Apr 10, 2026** (2.0.x); self-hosted remote with Entra + On-Behalf-Of; supports Azure Government [W51] |
| OCI Audit | data_source | Included with OCI | **365 days, fixed** [W52] | Typically **up to 15 min** [W52] | native → 6003 | none confirmed |
| OCI Cloud Guard | data_source | Free on paid tenancies [W53] | [check] | Minutes [check] | native → 2004 | none confirmed |
| OCI Connector Hub | pipeline | Free; pay for source / target services [W53] | n/a (moves data) | Near real time [check] | n/a (transport: Logging / Streaming → Object Storage, Streaming, Logging Analytics, Functions …) | none |
| Oracle Fusion Audit REST API (`POST /fscmRestApi/fndAuditRESTService/audittrail/getaudithistory`) | data_source | Fusion audit policies enabled per product [check] | Per Fusion audit settings [check]; **at most one month per request** [W54] | Batch pull | native → 3001, 3005, 6003 | none |

**Example card 1: Entra sign-in logs** (public facts only; a `tools` container document):
```json
{ "id": "tool:entra-signin-logs", "pk": "tools:identity", "doc_type": "vertex", "label": "Tool",
  "card_kind": "data_source", "tool_name": "entra.signins.list", "status": "candidate",
  "answers": ["who signed in where, when, with which method and Conditional Access result"],
  "license_required": "Microsoft Entra ID P1 or P2 for API access; Free tier keeps 7 days only",
  "retention_native": "P1/P2: 30 days; Free: 7 days",
  "typical_latency": "minutes (no published SLA); signInActivity up to 24 h",
  "normalization": "native", "asim_schema": "Authentication", "ocsf_targets": [3002],
  "cloud_availability": ["commercial", "gcc", "gcc_high", "dod"],
  "mcp_coverage": ["mcp:microsoft-enterprise (preview; global only)", "mcp:sentinel (if ingested)"],
  "gateway_tool_ref": null, "requires_approval_hint": false,
  "facts_checked_at": "2026-10-29", "facts_source": "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention" }
```
`cloud_availability` lists where Entra itself runs, not the MCP server. `gateway_tool_ref` stays `null` until the organization registers a real tool in the MCP gateway.

**Example card 2: OCI Audit**
```json
{ "id": "tool:oci-audit", "pk": "tools:cloud", "doc_type": "vertex", "label": "Tool",
  "card_kind": "data_source", "tool_name": "oci.audit.list_events", "status": "candidate",
  "answers": ["which OCI API calls happened, by whom, on what, in a compartment and time window"],
  "license_required": "included with OCI", "retention_native": "365 days (tenancy-wide, fixed)",
  "typical_latency": "up to ~15 minutes", "normalization": "native", "ocsf_targets": [6003],
  "mcp_coverage": [], "call_template": "{\"compartment_id\":\"<ocid>\",\"start_time\":\"<RFC3339, minute>\",\"end_time\":\"<RFC3339, minute>\"}",
  "facts_checked_at": "2026-10-29", "facts_source": "https://docs.oracle.com/en-us/iaas/Content/Audit/Tasks/settingretentionperiod.htm" }
```
Edges from cards: `emits` → OCSF classes (from `ocsf_targets`), `normalized_as` → ASIM schema (T0 stub `asim@<version>`), `covered_by_mcp` → `McpServer`, and `telemetry_coverage` from the items they cover (§2.12).

### 1.4 T3 redesigned: the estate model (assets + services + dependencies)

**What it is for:** cross-team operations questions: exposure, blast radius, change review, and later the EA and A&A teams. It holds **identity, relationships and pointers**, not live state. Live state (is it up? what's its current config?) comes from the tools and systems of record, through T2.

**Borrowed from current practice, and why:**

| Source | What we borrow | Why |
|---|---|---|
| **ServiceNow CSDM 5** [W1][W2][W35] | The service layers: **Business Capability → Business Service → Service Instance** (CSDM 5's new name for "application service": a deployed stack per environment) **→ infrastructure CIs**. Also **Technology Management Service**, the provider-side service that underpins others. Keep CI (configuration item) and Asset (financial) as separate ideas. Business and technology services are single-level and are what CSDM uses for impact analysis and change approval. | It is the most widely used service-dependency model, and the organization's CMDB may already follow it **[ask]**. Matching it makes CMDB sync a mapping, not a redesign. |
| **ArchiMate 4** (Apr 27, 2026; replaces 3.2) [W3][W4] | Relationship meanings (the same 11 types as 3.2): **serving** (provides functionality to), **realization** (implements), **assignment** (runs / is performed by; in v4 also *application component → data object* = that component is the data's system of record), **access** (reads or writes data), **flow** (transfer), **composition / aggregation** (part of; composition is now a kind of aggregation where the parts go when the whole goes), **association**. Optional multiplicity on relationships. Element kinds: application component, application interface, data object, node, device, system software, location, and the merged cross-domain **service / process / function / event**. Also its idea of **derived relationships** (a chain of links implies a shorter one). | Precise, standard EA language. The future EA agent team can produce ArchiMate-style views straight from the graph. |
| **OSCAL 1.2.3, as the A&A interchange format (not a tier)** [W5][W6][W7][W8] | Import from OSCAL into T3 A&A items: **component definition** (what a product or service can do for controls), **SSP** (system, authorization boundary, components, inventory, per-component control implementation), **assessment results** (observations, findings, risks), **POA&M** (items tied to risks), and **control mapping** (IR 8477 relations). Everything links by UUID, and the graph keeps those UUIDs so items can be exported back to OSCAL. | The machine-readable A&A standard. Linking SSP components to estate items lets "what could this change hurt?" include "which controls does it touch?" |
| **W3C PROV-O** [W11] | Provenance as `was_attributed_to` (who), `was_generated_by` (which sync run), `was_derived_from` (which source record) | The standard provenance vocabulary. Replaces doc-set-only naming (§2.8). |
| **Single timeline + daily snapshots** (adopted, T2; replaces full bitemporal) [W33][W41] | Every estate edge and vertex carries **valid time** (`valid_from` / `valid_to`: when it was true in the world). **Record time is not stored per fact.** It comes from immutable **daily snapshots** of the whole estate tier (the neutral JSON Lines export in §3.7), plus each sync run's `generated_by` | Fowler advises avoiding full bitemporal history unless retroactive corrections matter, because it "complicate[s] a system quite significantly", and points to snapshots as the simpler alternative [W33]. Snapshots answer "what did we believe on day X" exactly, at almost no query-time cost (§2.5). |

**Identity sub-domain:** users, service principals, managed identities, groups, roles and privileged assignments (PIM-eligible vs active) and devices are now part of T3. See §2.11. Every estate and identity item also carries **telemetry coverage** (§2.12).

**Pointers to systems of record:** every estate vertex carries `sor` (the primary system), `sor_key` (its record ID), `sor_url`, `last_synced`, plus the confidence properties in §2.9. The graph is never the master copy. Promotion rule (revised): a CI earns a vertex if a service, owner, exposure or control depends on it, **or** if it faces the internet, **or** if a security source reports it (scanner, EDR, attack-surface tool), even when no other source knows it. CSDM's guidance is to model what you use for service impact and change [W1]. Attack-surface practice keeps weakly tied assets in a review queue instead of dropping them [W25]. 800-53 CM-8 expects an inventory that "includes all components within the system" [W20].

---

## 2. Vertex and edge model

### 2.1 Ideas borrowed from D3FEND (unchanged)
1. Artifacts are the bridge between attack and defense. OCSF classes and RFC fields are records about artifacts.
2. Stable, readable IDs are identities.
3. Meaningful relationship verbs.
4. Ontology classes become labels, and inference is precomputed and marked `derived`.

**New:** D3FEND's digital artifacts also bridge to the **estate**. An estate `Compute` or `DataStore` carries `d3_artifact_class`. So "technique X → which of *our* assets have the artifact it touches → which tools observe them" becomes one template that walks across the `frameworks`, `estate` and `tools` containers (§3.2, §5).

### 2.2 Properties on every vertex

`id` (immutable), `pk`, `doc_type` (`vertex`; edges and control documents in §2.10), `key`, `name`, `summary`, `tier`, `ns`, `fw_version` (T0/T1), `status`, `locked` (T0), `authority`, `source_uri`, `source_sha256`, `loader_version`, `change_set`, plus PROV-style `attributed_to`, `generated_by`, `derived_from` (§2.8).

Estate vertices add `sor`, `sor_key`, `sor_url`, `last_synced`, `valid_from`, `valid_to`, `classification`, and the confidence properties (`confidence`, `confidence_band`, `confidence_reasons`, `sources_seen`, `match_rule`, `first_observed`, `last_observed`, `owner_verified_at`, `confidence_model`; §2.9). The full list for every label lives in the schema spec (§3.7).

Cosmos DB for NoSQL limits: items up to 2 MB, and any JSON is allowed. **House rule:** keep properties flat (strings, numbers, booleans, string arrays), apart from one small `props` object on edges (§2.10). That keeps the schema portable, and Fabric mirroring flattens nested objects to strings anyway [M8].

**ID formats:**
- T0/T1: `<ns>@<version>:<key>`, e.g. `attack-ent@v20.0:T1059.001`, `attack-ics@v20.0:T0855`
- Estate: `<kind>:<sor>:<sor_key>`, e.g. `ci:cmdb:abc123`. The SoR key keeps IDs stable across syncs.
- Cosmos forbids `/ \ ? #` in IDs.

### 2.3 Vertex labels: T0, T1, T2 (including ICS / Mobile)

| Tier | Labels |
|---|---|
| Registry | `Framework`, `FrameworkVersion`, `CrosswalkSet`, `ChangeSet`, `Approval`, **`ApprovalPolicy`**, **`Role`** |
| T0 CoSAI | `RfcDocument`, `RfcStep`, `RfcField`, `CorpusAttack`, `CorrelationPattern` |
| T0 Risk Map | `RmComponent`, `RmRisk`, `RmControl` |
| T0 OTel / OCSF | `OtelAttribute`, `OtelOperation`, `OtelMetric`, `OtelEvent`, `OtelSignalType`; `OcsfCategory`, `OcsfClass`, `OcsfObject`, `OcsfAttribute`, `OcsfProfile`, `OcsfEnumValue` |
| T0 ATT&CK | `AttackTactic`, `AttackTechnique` (with `domain` = enterprise / ics / mobile; `is_sub`), `AttackMitigation`, `AttackDetectionStrategy` (STIX `x-mitre-detection-strategy`, one per technique), `AttackAnalytic` (`x-mitre-analytic`, platform-specific), `AttackDataComponent` (`x-mitre-data-component`; log sources stored as a property), `AttackAsset` (ICS `x-mitre-asset`). Edges: strategy -`detects`→ technique, strategy -`has_analytic`→ analytic, analytic -`uses_component`→ data component. Data Sources are deprecated and not loaded. v20 sizes: Enterprise 703 strategies / 1,770 analytics / 106 components; Mobile 124 / 211 / 29; ICS 106 / 302 / 36, plus 18 assets [W9][W21]. |
| T0 ATLAS / D3FEND | `AtlasTactic`, `AtlasTechnique`, `AtlasCaseStudy`, `AtlasMitigation`; `D3Tactic`, `D3Technique`, `D3Artifact` |
| T0 stubs / later | `ExtConstruct`, `GovernanceOutcome`; `NistControl`, `NistParameter`, `NistBaseline`, `NistAssessmentObjective` (loaded from OSCAL), `CsraElement` |
| T1 | `Correspondence`, `Ask`, `ProposedConstruct`, `Note`, `Mapping` (generic, carrying IR 8477 relation and OSCAL-style provenance) |
| T2 | `McpServer`, `Tool`, `SystemOfRecord` |

### 2.4 Estate labels and edges (T3, new)

**Vertex labels (grouped like CSDM domains and ArchiMate 4 domains):**

| Group | Labels | Plain meaning |
|---|---|---|
| Business | `BusinessCapability`, `BusinessService`, `ServiceOffering` | What the organization does and the services people use |
| Service / application | `ServiceInstance`, `BusinessApplication`, `AppComponent`, `TechService` | Deployed app stacks per environment, the apps, their parts, shared tech services |
| Interfaces / data | `Interface` (API, endpoint, queue), `DataStore` (DB, bucket, share), `DataObject` (logical data with classification) | How things talk and where data lives |
| Technology | `Compute` (VM, container, cluster, cloud resource, serverless), `Device` (server, network device, OT controller, with `ci_class`), `SystemSoftware` | What runs things |
| Network / exposure | `NetworkZone` (internet, DMZ, corp, OT, cloud VNet), `ExposurePoint` (public IP, DNS name, URL, VPN, LB listener, partner link), `Flow` (reified connection: from, to, port, protocol, rule ref) | Where things sit and how they are reached |
| Place / people | `Location` (site, building, data center), `Owner` (team or group pointer only) | Who owns it and where it is |
| Config / change | `ConfigBaseline` (pointer to desired config), `ChangeRecord` (pointer to ITSM change), `Incident` (later) | What is changing |
| A&A (OSCAL, §2.7) | `System`, `AuthorizationBoundary`, `ComponentDefinition`, `ControlImplementation`, `AssessmentResult`, `Observation`, `Finding`, `Risk`, `PoamItem`, `Evidence` | Controls and their proof |
| EA (§2.7) | `ArchView`, `ArchDecision`, `Standard`, `Plateau` (target / transition state), `WorkPackage`, `ValueStream` | Architecture views and roadmaps |

**Edge labels:** ArchiMate meanings in brackets. Each edge carries `valid_from` / `valid_to`, `evidence_kind` (`declared` / `observed` / `inferred`) and the same confidence properties as vertices (§2.9).

| Edge | From → to | Meaning |
|---|---|---|
| `depends_on` [serving, reversed] | consumer → provider | Needs it to work. `dep_type` = `hard` (down if it's down) / `soft` (degraded) / `failover`. |
| `runs_on` [assignment] | ServiceInstance / AppComponent / Compute → Compute / Device | Runs there |
| `realizes` [realization] | AppComponent → ServiceInstance; ServiceInstance → BusinessService | Implements |
| `serves` [serving] | TechService → ServiceInstance; BusinessService → BusinessCapability | Provides to |
| `part_of` [composition / aggregation] | part → whole | Membership |
| `accesses` [access] | AppComponent → DataStore / DataObject | `mode` = read / write / both. Add `is_sor=true` when the component is the data's system of record (ArchiMate 4 assignment) |
| `stores` | DataStore → DataObject | Holds data |
| `in_zone` | Compute / Device / ExposurePoint → NetworkZone | Sits in |
| `exposed_via` | ServiceInstance / Compute / Interface → ExposurePoint | Reachable through |
| `flow_from`, `flow_to` | Flow → endpoints | One allowed connection |
| `located_at` | Device / Compute → Location | Physical place |
| `owned_by`, `supported_by` | anything → Owner | Accountability |
| `recorded_in` | anything → SystemOfRecord | Pointer, with `sor_key` |
| `has_baseline` | CI → ConfigBaseline | Desired config pointer |
| `changes` | ChangeRecord → CI / ServiceInstance | Change touches it |
| `observed_by` | CI → T2 Tool | Which tool reports on it |
| `has_artifact_class` | CI → D3Artifact | Bridge to T0 |

**Mirror edges for outward walks (derived, rebuildable):**
- `impacts`: one mirror for every dependency-type edge (`depends_on`, `runs_on`, `serves`, `realizes`, `accesses` write, `flow_to`). It points from the *provider* to the *thing that would be hurt*. It carries `via` (the original label) and `dep_type`. Blast radius then only ever follows `impacts` edges stored in the current item's own partition (§2.10).
- Identity edges and their mirrors (`privileged_on`, `has_member`, `owned_by_principal`) are in §2.11; `telemetry_coverage` edges in §2.12.
- `exposes` (ExposurePoint → item), `zone_contains` (NetworkZone → member), `changed_by` (CI → ChangeRecord), `implements_for` (CI → ControlImplementation; mirror of `by_component`).

### 2.5 Versioning and locking

**T0/T1 (updated for NoSQL):**
- IDs never change. Each framework version gets its own shelf, which is one logical partition: `pk = <framework>@<version>`.
- `supersedes` and `replaced_by` link versions.
- **Staging is invisible.** While a ChangeSet is `staged`, a loader writes into the new shelf. Readers find versions only through the registry pointers, so they never see a half-loaded shelf.
- **Shelf manifest and lock.** Each shelf holds one manifest document: `id = "_shelf"`, with `locked`, `manifest_sha256`, `change_set` and `write_seq`. The hash is SHA-256 over RFC 8785 canonical JSON of the publisher vertices and edges. Changing that canonicalization changes existing hashes; see `TESTING.md`. Every loader write is a **transactional batch** inside the shelf (at most 100 operations and 2 MB per batch [M1]). The batch's first operation is a conditional patch of `_shelf` (filter `FROM c WHERE c.locked = false`). If the shelf is locked, the whole batch fails and nothing is written. The lock check and the write are now one atomic step.
- **Every change is a ChangeSet** (manifest hash), and only an **Approval** moves it forward.
- **Promote = two batches.** "Overwrite" becomes "promote":
  1. In the shelf partition: set `_shelf.locked = true`. This step is refused if the manifest hash differs from the approved one.
  2. In the `registry` partition, as one batch:
     - replace the pointer document `fw:<framework>` (`current`, `previous`), using an **ETag check** (`if_match_etag`) so a parallel promotion can't overwrite it;
     - replace the `FrameworkVersion` status documents (new → `current`, old current → `previous`, old previous → `archived`);
     - create the `Approval` document;
     - set the ChangeSet to `promoted`.

  Either all of step 2 happens or none of it does. If step 2 fails after step 1 succeeded, the shelf is locked but not yet current, which is harmless; retry step 2. **Rollback** is the same batch with the slots swapped back, plus a new `Approval`.
- **Retention:** current + previous live, older `archived` (hidden, kept, snapshot exported), with exceptions E1 and E2 (§1.1). Archiving is only a status change in the registry. Shelf documents are never deleted.

```python
# Promote step 2: one atomic batch in the 'registry' partition (sketch; azure-cosmos >= 4.17.1)
from azure.cosmos.exceptions import CosmosBatchOperationError
ptr = registry.read_item("fw:attack-ent", partition_key="registry")        # has _etag
new_ptr = {**ptr, "current": "v20.0", "previous": ptr["current"]}
ops = [
    ("replace", (ptr["id"], new_ptr), {"if_match_etag": ptr["_etag"]}),   # optimistic concurrency
    ("patch", ("fv:attack-ent@v20.0", [{"op": "set", "path": "/status", "value": "current"}]),
              {"filter_predicate": "FROM c WHERE c.status = 'staged'"}),
    ("patch", (f"fv:attack-ent@{ptr['current']}", [{"op": "set", "path": "/status", "value": "previous"}])),
    ("patch", (f"fv:attack-ent@{ptr['previous']}", [{"op": "set", "path": "/status", "value": "archived"}])),
    ("create", (approval_doc,)),                                           # approver, staged_by, gateway_audit_ref
    ("patch", (change_set_id, [{"op": "set", "path": "/state", "value": "promoted"}]),
              {"filter_predicate": "FROM c WHERE c.state = 'approved'"}),
]
try:
    registry.execute_item_batch(batch_operations=ops, partition_key="registry")
except CosmosBatchOperationError as e:     # nothing was written; e.error_index says which op failed
    raise PromotionRefused(e.error_index) from e
```
The promote tool checks the separation-of-duties rules (§2.6) *before* it builds the batch. The batch format and limits come from Microsoft's documentation [M1]; the code has not been run against Cosmos (it still needs a test against the emulator or a real account).

**Estate (new):** the estate is not "locked"; it changes daily.
- **Single timeline (T2).** Sync jobs inside your organization keep the graph as *current knowledge plus valid-time history*. When something stops being true (a dependency removed, a server retired), they set `valid_to` on the old edge or vertex and add the new one. When a source **corrects** a mistake (the fact was never true), they fix the fact in place and record the correction in provenance (`generated_by`, `derived_from`). They don't keep a second timeline.
- **Atomic writes per item.** A sync job writes an estate vertex and its own outgoing edges (same partition) in one transactional batch, with an ETag check on the vertex so two syncs can't overwrite each other. Large items are split across batches of 100 operations.
- **Mirror edges come from the change feed.** A change-feed processor [M9] reads each new or changed primary edge and upserts or closes its mirror in the target's partition (§2.10). Facts are closed by setting `valid_to`, never hard-deleted, so the default "latest version" change-feed mode is enough. (That mode doesn't report deletes [M9].) A retention purge deletes both sides explicitly. Mirrors lag by seconds, and a rebuild job can regenerate all of them from the primaries.
- **Daily snapshots.** After the nightly reconcile job (§2.9), the estate tier is exported to the neutral JSON Lines format (§3.7), with `schema_version`, `confidence_model` and the sync-run IDs. It is written to Blob storage with an **immutability (WORM) policy** [W41]. Size estimate: 1–3 GB raw, a few hundred MB compressed, per day.
- **How "as of" blast-radius questions work:**
  - *"What was true on date D?"* (valid time): run the normal template with `as_of=D`. Each hop keeps only items with `valid_from ≤ D < valid_to`. This works for as long as closed facts are kept in the graph (retention).
  - *"What did we believe on date D?"* (record time, e.g. for an incident review): the MCP server loads snapshot D into a scratch in-memory graph (a scratch Cosmos container, or the in-memory stand-in used in tests, holding the same documents) and runs **the same template** on it. The answer is exactly what the live graph would have said that day, apart from changes made later in the day.
  - Every answered estate query is logged with its parameters and the **snapshot ID in force**. So "what did the agent tell the change board on date D?" is a log lookup, not a reconstruction.
- Closed facts older than the agreed window are removed from the live graph only by an approved retention policy **[to be decided]**. They stay in the snapshots, which follow the "archived, never deleted" rule.
- Estate writes come only from approved **sync pipelines** (one per system of record). Agents propose (`authority=proposed`) and never write directly.

### 2.6 Approvals: one approver through the MCP gateway now, roles later

How it works, simply:
1. A loader stages a ChangeSet. Staged data is invisible to queries.
2. Promotion is exposed as one tool, `promote_change_set`, on a separate **admin** MCP server. The read-only graph MCP server has no write tools.
3. In the MCP gateway that tool is set to "always ask". The MCP gateway shows an approval card with the exact tool and every parameter, waits for a person, and treats no answer as no. It records who approved (and, where the gateway supports it, streams the record to the SIEM).
4. Card parameters: change-set ID, framework and version, manifest hash, diff summary (added / changed / retired counts).
5. On approval, the admin server verifies the signed `gateway_audit_ref` (see [GATEWAY-AUDIT-REF.md](GATEWAY-AUDIT-REF.md)), then locks the shelf, writes an `Approval` document (`approver_identity`, `approver_role`, verified `audit_id` in `gateway_audit_ref`, time) and flips the pointer **in one transactional batch** in the `registry` partition (§2.5). A missing or invalid reference refuses the write.

**RBAC-ready:** an `ApprovalPolicy` vertex maps a change class (e.g. `t0.framework.promote`, `t1.org_overlay`, `t3.sync.policy`, `schema.change`, `t3.source_trust`) to the required `Role` and number of approvers. In Phase 1 there is one policy: every class requires role `graph-approver`, held only by the build owner. Later, roles map to the MCP gateway / Entra groups. The MCP gateway already restricts tools per group, so the MCP gateway enforces who can approve and the graph records it.

**Phase 1 and design (T3):** the build owner alone approves, through the MCP gateway cards, as above.

**Build roles:** the **build owner** is accountable and is the approver. A hands-on **build lead** runs the IaC and deploys, and stages changes **[to be named]**. For separation of duties the **build lead stages and the build owner approves**. The build lead's identity is the `staged_by` the promote tool checks, so the build lead can never approve their own change (AC-5 [W20]). The same split applies to infrastructure changes: the build lead opens the IaC change, and the build owner approves it in the organization's pipeline.

**Before any production estate data, or any production promotion (required; 800-53 AC-5 says to "define system access authorizations to support separation of duties" [W20]):**
1. **A named delegate approver** holds role `graph-approver` alongside the build owner **[to be named]**. That covers absence and removes the single point of failure.
2. **The stager can't approve.** Each ChangeSet records `staged_by` (the loader's or sync job's identity plus the person who triggered it). `promote_change_set` refuses when the approver identity equals `staged_by` or the change set's `requested_by`. The `Approval` vertex records both identities, so this can be audited.
3. **Separate groups in the MCP gateway:** the group that can run loaders or stage changes is not the group allowed to call `promote_change_set` (the MCP gateway per-group tool restriction; vendor claim, unverified).
4. **Policy, not code:** `ApprovalPolicy` gets `min_approvers` (1 now) and `separation_required=true`. Later, role-based approval just adds roles and raises `min_approvers` for high-impact classes (e.g. `t3.source_trust`, `schema.change`). There is no redesign.

### 2.7 Extending to EA and A&A without a reload

Graphs don't need a fixed schema up front. New labels and edges are just new items, and old ones are untouched. The only reload-level decision is the partition key (and the container it lives in), and §3 fixes that now for every tier, including future ones. New labels just add document shapes to the LinkML spec (§3.7).

**A&A (RMF-style), following OSCAL's three layers [W5][W8].** OSCAL is the format these arrive in: the control layer is T0, loaded from NIST's OSCAL files; the other two layers are T3 items imported from the organization's OSCAL documents.

| OSCAL layer | Graph | Links to |
|---|---|---|
| Control layer: catalog, profile (baseline), control mapping | T0 `NistControl`, `NistBaseline`, `NistAssessmentObjective` (`nist80053@5.2.0`), loaded from OSCAL; T1 `Mapping` with IR 8477 relations | D3FEND / ATT&CK mitigations, CSF |
| Implementation: component definition, SSP | `ComponentDefinition` (e.g. "Entra ID supports AC-2, IA-2"); `System` -`has_boundary`→ `AuthorizationBoundary` -`contains`→ estate items; `ControlImplementation` (`status`, `responsible_role`, `inherited_from`) -`implements`→ `NistControl`, -`by_component`→ estate item or `Tool` | T3 estate, T2 tools |
| Assessment: assessment results, POA&M | `Observation` -`evidence_from`→ Tool / Evidence (blob hash); `Finding` -`about`→ ControlImplementation; `Risk` -`on`→ estate item; `PoamItem` -`remediates`→ Risk, with milestones and dates | T2 tools as evidence sources |

A&A items also carry the confidence properties (§2.9), so a control implementation tied to a low-confidence component is visibly weaker evidence. OSCAL documents themselves (SSP JSON etc.) stay files in a repository or GRC tool. The graph holds their IDs and links (`sor=oscal-repo`, `sor_key=<uuid>`). It stays a map, not the master copy.

**EA:** `ArchView` -`includes`→ any elements (a saved ArchiMate-style view), `ArchDecision` (ADR) -`affects`→ elements, `Standard` -`applies_to`→ elements, `Plateau` (current / target / transition) -`contains`→ elements, `WorkPackage` -`moves_to`→ Plateau.

The EA team can then ask: "which business capabilities depend on end-of-life system software?", "show the target-state view for fare collection", "which ADRs touch this service?"

### 2.8 (reserved)

Section number kept so that cross-references from code comments stay valid. The origin-tracking table from the internal plan is not part of this document.

### 2.9 Confidence model for the estate

**Why.** We can still ship capabilities and dashboards before the data is clean, as long as each answer says how sure it is. This is how mature tools work. ServiceNow's CMDB decides *which record is which* with identification rules, decides *whose value wins* with source-priority reconciliation rules, and marks data **stale** when a source has not refreshed it within a set window (default 60 days in CMDB Health) [W22][W23][W24]. Attack-surface tools such as Microsoft Defender EASM label each discovered asset by how strongly it is tied to known assets (Approved Inventory, Candidate, Requires Investigation) and keep the weak ones in a review queue instead of dropping them [W25]. Entity-resolution practice (the Fellegi–Sunter model, as in the open-source Splink tool) adds up evidence from each matching field into one match weight [W26]. The model below uses the same ideas, kept simple and explainable.

**Properties on every estate vertex and edge:**

| Property | Meaning |
|---|---|
| `sources_seen` | Which independent sources reported this item or link inside their refresh window (string array, e.g. `cmdb`, `azure-rg`, `dns`, `easm`, `flowlogs`, `apm`) |
| `corroboration` | How many independent sources that is |
| `match_rule` | How we decided records from different sources are the same thing: `strong_key` (cloud resource ID, serial number, MAC, certificate fingerprint), `composite` (name + IP + zone), `weak` (name only), `manual` (a person linked them) |
| `first_observed`, `last_observed` | First and most recent sighting by any source |
| `conflicts` | Key attributes where sources disagree and no rule settled it (e.g. owner, zone, environment) |
| `evidence_kind` (edges) | `declared` (CMDB or owner says so), `observed` (traffic, APM traces, flow logs), `inferred` (derived from other edges) |
| `owner_verified_at` | When the owning team last confirmed it (optional) |
| `confidence` | Score from 0 to 1 |
| `confidence_band` | `high` / `medium` / `low` / `unverified` |
| `confidence_reasons` | Short codes that explain the score, e.g. `single_source`, `stale_45d`, `weak_match`, `owner_conflict`, `not_in_cmdb` |
| `confidence_model` | Version of the scoring rules, e.g. `conf@1.0`, so old scores can be reproduced |

**Source trust is data, not code.** A `SourceTrust` vertex in the registry gives each source a trust weight (0–1) and a refresh window, per label and, where needed, per attribute. Example: cloud inventory 0.95 for `Compute`, window 1 day; network discovery / scanner window 7 days (CISA BOD 23-01 sets 7-day automated asset discovery as the federal baseline [W37]); CMDB 0.8, window 30 days (stricter than CMDB Health's 60-day stale default [W24]); owner spreadsheet 0.5.

**Independence.** Each `SourceTrust` entry also lists `fed_by`, meaning the sources it copies from. Sources linked by `fed_by` count as **one** source when corroboration is counted. A CMDB filled by the discovery tool does not confirm the discovery tool. This is the same idea as ServiceNow's data source precedence and data refresh rules [W22][W23]. Changes to it go through a ChangeSet and the build owner's approval (§2.6). The weights above are placeholders **[the deploying team to set]**.

**How the score is computed** (inside your organization, by a nightly reconcile job that runs after the sync pipelines):
1. **Freshness per source.** If the source saw the item within its refresh window, freshness = 1. After that it falls in a straight line to 0 at three times the window.
2. **Evidence per source** = trust × freshness.
3. **Combine independent sources** (after merging `fed_by` groups, keeping the best one) so each removes part of the remaining doubt: `combined = 1 − (1 − e1)(1 − e2)…`. Two 0.8 sources give 0.96; one gives 0.8.
4. **Match strength** multiplies the result: `strong_key` 1.0, `manual` 1.0, `composite` 0.85, `weak` 0.6.
5. **Conflicts** subtract 0.15 each, down to a floor of 0.
6. **Owner confirmation** within 180 days raises a medium score to high.
7. **Bands:** high ≥ 0.80 *and* at least two sources (or one source plus owner confirmation); medium 0.50–0.79; low 0.20–0.49; unverified below 0.20.

All numbers are **starting points**. Check them against a sample the owners review by hand, and tune them so that "high" really is right about 9 times in 10. Change `confidence_model` each time they are tuned. If strong keys are rare (OT devices, older on-premises kit), the match step can later use a trained Fellegi–Sunter model [W26]. Start with simple rules.

**Paths.** A path is only as strong as its weakest link. Path confidence = the lowest edge or vertex confidence along the path. The MCP server works this out as it walks, because each reached item keeps its parent link (§5).

**The security twist.** For exposure, a *low* confidence item can be the most important one. If the external scan sees a host that the CMDB does not know (`not_in_cmdb`), that is shadow IT, a top finding. It must never be filtered out. EASM handles this with a "Requires Investigation" queue [W25], and so does this design (below).

**How queries use it:**
- **Annotate by default.** Every template returns `confidence_band` and `confidence_reasons` for each item, plus a summary count per band.
- **Filter on request.** Templates take `min_band` (default `low`; dashboards use `medium`). The filter is a plain `ARRAY_CONTAINS(@bands, c.confidence_band)` condition in each hop's query, so it is portable.
- **Say what was left out.** A filtered answer always reports how many items were excluded: "37 items impacted (high / medium); 12 more possible (low)".
- **Never claim absence when coverage is weak.** Change review says "no known impact; 4 of 6 changed CIs are low confidence", not "no impact".

**How dashboards show it:**
- Every number and list shows its **band mix** (a stacked bar: high / medium / low / unverified) and an "as of" time.
- Badges use **words and icons as well as colour**, so they stay readable without colour.
- Blast-radius diagrams: solid lines for high, dashed for medium, dotted for low. Unverified links are hidden unless the user turns them on.
- **"Needs correlation" queue:** items seen by only one source, weak matches and conflicts, sorted by criticality and exposure. Owners work through it, and every fix raises confidence.
- **Data-quality page** per source, using CMDB Health's measures [W24]: stale %, duplicate candidates, orphans (no relationships), missing required fields.
- **Trend line:** the share of critical services at high confidence. This tells the team when an answer is solid enough to automate.
- Dashboard tool: **[ask]**. Data comes through the read-only graph MCP server or a scheduled export.

### 2.10 Document model for Cosmos DB for NoSQL

**In plain words:** every item (a vertex) is one JSON document. Every link (an edge) is its own small document, filed in the drawer (partition) of the item it starts from. If we also need to walk the link backwards, a mirror copy is filed in the target's drawer. To find an item's neighbours, the code opens one drawer and asks for its edge documents.

**Why separate edge documents, not an embedded list of links:** Microsoft's modeling guidance says not to embed lists that can grow without limit, and items are capped at 2 MB [M4]. A hub such as DNS can have tens of thousands of links. Separate edge documents also let each link carry its own valid time, confidence and provenance. They can be updated without rewriting the vertex, and they map one-to-one to the neutral JSON Lines export (§3.7).

**Vertex document** (estate example; T0/T1 vertices look the same, with `pk = <framework>@<version>`):
```json
{ "id": "ci:cmdb:sqlprod07", "pk": "ci:cmdb:sqlprod07", "doc_type": "vertex",
  "label": "Compute", "tier": "T3", "name": "sqlprod07", "criticality": "high",
  "is_hub": false, "owner_ref": "grp:dba", "sor": "cmdb", "sor_key": "abc123",
  "sor_url": "https://…", "valid_from": "2026-03-02T00:00:00Z", "valid_to": "9999-12-31",
  "confidence": 0.86, "confidence_band": "high", "confidence_reasons": [],
  "sources_seen": ["cmdb", "azure-rg"], "match_rule": "strong_key", "confidence_model": "conf@1.0",
  "generated_by": "sync:cmdb:2026-10-29T02:00Z", "schema_version": "schema@3.0.0" }
```

**Edge document** (stored in the source vertex's partition, `pk = src_pk`):
```json
{ "id": "e~depends_on~9f2c1a…", "pk": "si:fares-api-prod", "doc_type": "edge",
  "label": "depends_on", "src": "si:fares-api-prod", "src_pk": "si:fares-api-prod",
  "dst": "ci:cmdb:sqlprod07", "dst_pk": "ci:cmdb:sqlprod07",
  "dst_label": "Compute", "dst_name": "sqlprod07", "dst_is_hub": false,
  "dep_type": "hard", "evidence_kind": "declared", "derived": false, "owner_tier": "T3",
  "valid_from": "2026-03-02T00:00:00Z", "valid_to": "9999-12-31",
  "confidence": 0.80, "confidence_band": "high", "props": { },
  "schema_version": "schema@3.0.0" }
```
- **Mirror edge:** the change-feed job writes `impacts` from `ci:cmdb:sqlprod07` to `si:fares-api-prod`, stored in partition `ci:cmdb:sqlprod07`, with `via = "depends_on"`, `derived = true` and `mirror_of = <primary edge id>`. Blast radius then only ever reads the start item's own partition, then the next item's, and so on.
- **Edge IDs are deterministic:** `e~<label>~<hash(src, dst, valid_from)>`. Re-running a sync or the mirror job upserts the same document instead of making duplicates. (Cosmos forbids `/ \ ? #` in IDs.)
- **Copied target fields** (`dst_label`, `dst_name`, `dst_is_hub`, and a few label-specific ones such as a change's `state` in `props`) let a walk filter and label results without reading the target. The mirror job refreshes them when the target changes. They are a cache: the target vertex stays the truth.
- **`props`:** a small object for label-specific edge fields (`mode`, `is_sor`, `port`, `coverage` …). Everything else stays flat (strings, numbers, booleans, string arrays). That keeps the schema portable, and Fabric mirroring turns nested objects into JSON strings anyway [M8].
- **Other document types:** `pointer` (registry `fw:<framework>`), `shelf` (`_shelf` manifest), `change_set`, `approval`. All are defined in the LinkML spec (§3.7).
- **Cross-container edges:** `dst_container` is set when the target sits in another container (e.g. estate `observed_by` → a tool card in `tools`). The code reads it from there.

### 2.11 Identity sub-domain of T3 (zero trust user pillar)

**What it is for:** answering "who (or what) can reach this asset, with what privilege, and how is it seen?" This is the zero trust user pillar. It covers human users, service principals and managed identities, the groups and roles that give them access, privileged assignments (including PIM-eligible vs active), and the devices they use. It is part of T3: the same confidence model (§2.9), the same valid time and snapshots (§2.5), and **classified restricted** like the rest of the estate. Live data stays in the systems of record. The graph holds identities, relationships and pointers, **never sign-in events, credentials or secrets**.

**Systems of record:** `sor` = `entra` (Microsoft Entra ID; Graph object IDs), `oci-iam` (OCI IAM identity domains; OCIDs), `ad` (on-premises Active Directory; objectGUID and SID), plus Azure RBAC (role assignments read from Azure Resource Graph's `authorizationresources`) for Azure resource scopes. An HR system for `Person` is a later option **[ask]**.

**Vertex labels (new):**

| Label | Meaning | Key properties |
|---|---|---|
| `IdentityStore` | A directory: Entra tenant, OCI identity domain, AD forest / domain | `store_kind`, `cloud` (commercial / GCC / GCC High) |
| `UserAccount` | A human account in one store | `upn` / `sam`, `account_enabled`, `user_type` (member / guest), `hybrid_synced`, `last_sign_in_at` (pointer value, not events) |
| `ServicePrincipal` | An application or workload identity (Entra enterprise app / app registration, OCI dynamic-group principal, AD service account) | `app_id`, `sp_kind`, `credential_kinds` (names of kinds only, e.g. `certificate`, never values) |
| `ManagedIdentity` | Azure managed identity (system- or user-assigned) | `mi_kind` |
| `Group` | A security group, role-assignable group, dynamic group, or OCI / AD group | `group_kind`, `is_role_assignable`, `is_dynamic`, `is_hub` for very large groups |
| `IdentityRole` | A role definition: Entra directory role, Azure RBAC role, OCI policy statement set, AD privileged group role | `role_kind`, `is_privileged` (the organization's privileged-role list, seeded from the vendor's own flag where one exists [check]) |
| `Device` (existing label, extended) | End-user and admin devices join the existing `Device` label instead of a new one | adds `entra_device_id`, `join_type`, `is_compliant`, `is_managed`, `device_kind = user_endpoint` |

The registry's `Role` (approver roles, §2.6) is a different thing. That is why identity roles are called `IdentityRole`.

**Edges (new):**

| Edge | From → to | Meaning / properties |
|---|---|---|
| `in_store` | any principal / Group / IdentityRole → IdentityStore | Which directory it lives in |
| `member_of` | UserAccount / ServicePrincipal / ManagedIdentity / Group → Group | `membership_kind` = direct / dynamic / nested; `assignment_type` = active / **eligible** (PIM for Groups) |
| `assigned_role` | principal or Group → IdentityRole | **`scope_id`** (the estate item, subscription, compartment or `/` it applies to) and `scope_kind`; **`assignment_type` = `active_permanent` / `active_time_bound` / `eligible`** (PIM); `start`, `end`; `via` (direct / group) |
| `owns` | UserAccount / ServicePrincipal → ServicePrincipal / Group / estate item | Ownership (an owner can change it) |
| `signs_in_to` | UserAccount / ServicePrincipal / ManagedIdentity → ServicePrincipal / BusinessApplication / estate item | **Observed, aggregated:** `first_observed`, `last_observed`, `sign_in_count_30d` band. Never individual events. |
| `uses_device` | UserAccount → Device | Primary or registered user; observed or declared |
| `manages` | UserAccount → UserAccount (manager); UserAccount / Group → Device or estate item (admin unit / device admin) | Org line or admin responsibility; `manage_kind` |
| `identity_of` | ManagedIdentity → Compute | The resource the managed identity belongs to |
| `represents` | ServicePrincipal → BusinessApplication / AppComponent | Links app identities to the estate model |
| `same_identity_as` | UserAccount ↔ UserAccount (Entra ↔ AD ↔ OCI) | Same person or workload across stores, with `match_rule` (e.g. the hybrid sync anchor = `strong_key`; federated `externalId` = `strong_key`; name / email only = `weak`) |

**Mirror edges (derived):**
- `privileged_on`: scope item → principal, for every privileged `assigned_role`, carrying `assignment_type`. Then "who can control this server?" reads only the server's own partition.
- `has_member`: Group → member.
- `owned_by_principal`: owned item → owner.

**How it joins the rest of the graph:**
- **Change review (c)** adds "who holds privileged access to the changed CIs (active vs eligible)".
- **Blast radius (b)** gains an *identity* variant: "if this account or service principal is compromised, what can it reach?" This walks `member_of` → `assigned_role` → scope → `impacts`, with the same caps.
- **Exposure (a)** can show which externally exposed apps allow guest or service-principal sign-in.

**Partitioning re-checked:** identity items go in the `estate` container with **`pk = id`**, like other estate items:
- Walks constantly cross between identities and assets ("who can admin X", "what can Y reach"), so the same container keeps those walks simple.
- The classification is the same (restricted), so there's no RBAC reason to split.

Size estimate [confirm for your estate]: ≈ 20k–60k principals, 5k–20k groups, 0.2–1M membership edges (plus mirrors), 10k–50k role assignments, and 20k–40k devices. That's roughly 1–3 GB more, still one or two physical partitions.

The largest groups (e.g. "all staff", ≈ 15k members) put ≈ 7–8 MB of `has_member` edges in one partition, far below 20 GB. Such groups are marked `is_hub`, so identity blast radius reports them but doesn't expand them by default.

A separate `identity` container was considered. It is only worth it if the organization later needs identity access split from asset access (e.g. the IAM team vs operations). Moving later is a copy job, because `pk` values don't change.

**Write-volume rule:** `signs_in_to` is aggregated and rewritten only when a new pair appears or `last_observed` moves to a new day. Sign-in volume therefore doesn't drive RU (§4.2).

### 2.12 Telemetry coverage on every estate and identity item

**The problem:** "no sign-ins seen" can mean "nobody used it", or "we aren't collecting sign-ins for it" (no license, not onboarded, connector broken, outside retention). Agents and dashboards must never confuse the two.

**Coverage expectations are data.** A `CoverageExpectation` document in the registry says, per label (and optionally per `ci_class` or zone), which **signals** should be collected and which tool cards can supply them. Changes go through a ChangeSet and the build owner's approval (§2.6). Signals use a small enum tied to OCSF:

| Signal | Typical OCSF classes |
|---|---|
| `identity_auth` | 3002 |
| `directory_audit` | 3001, 3004, 3005, 3006, 3008 |
| `cloud_control_plane` | 6003 |
| `saas_audit` | 6003 |
| `email` | 4009 |
| `endpoint` | 1007 Process Activity, 1001 File System Activity and other System Activity classes |
| `network` | 4001 Network Activity |
| `detection` | 2004 |

Example: every `UserAccount` in Entra expects `identity_auth` from `tool:entra-signin-logs` and `directory_audit` from Entra audit logs. Every Windows `Compute` expects `endpoint` from Defender XDR.

**What the coverage job writes** (inside your organization, nightly, after the syncs; derived, `owner_tier = T2`):
- For every expected (item, signal, source) triple, a **`telemetry_coverage` edge** item → tool card (`dst_container = tools`), with `props`:
  - `signal`;
  - `status` = `covered` / `partial` / `queryable_at_source` / `not_covered` / `unknown`;
  - `reason` = `license_gap` / `not_onboarded` / `agent_missing` / `connector_down` / `outside_retention` / `not_supported` / `out_of_scope` / `not_evaluated`;
  - `evidence` (how we know, e.g. license assignment report, onboarding status, last event time from the tool);
  - `last_event_at`, `checked_at`.

  The edge also carries the normal confidence fields (§2.9).
- A flat summary on the item itself: `cov_identity_auth`, `cov_directory_audit`, `cov_endpoint` and so on (same status values, or missing if never evaluated), plus `coverage_gaps` (string array such as `identity_auth:license_gap`). These keep the dashboard query to one indexed filter.
- **`queryable_at_source`: not in the SIEM, queryable at the source.** Organizations often keep
  high-volume telemetry out of the SIEM to control cost, while the source system still holds it.
  Such a signal is recorded as `queryable_at_source`, not `not_covered`. It counts as visibility:
  - it is **not** listed in `coverage_gaps`; the item lists the signal in `coverage_at_source` instead;
  - when several sources supply one signal, the best status wins, in this order: `covered`,
    `queryable_at_source`, `partial`, `unknown`, `not_covered`;
  - answers name the tool card for the source, so the agent can query it there (the tool card
    carries the pointer; the graph never copies the data).
- **"Unknown" is written explicitly.** If an expectation exists but no evidence was gathered, the status is `unknown` with `reason = not_evaluated`, never left blank. The dashboard counts a missing summary as unknown too.

**How queries use it:**
- Any template that reports activity (e.g. "has this account signed in in 30 days?") first reads the item's `cov_<signal>`. If it is `queryable_at_source`, the answer says the data is not in the SIEM but can be queried at the source, and names the tool card. If it is neither `covered` nor `queryable_at_source`, the answer says "**no data: not covered (license gap)**", not "no activity".
- Blast-radius and change-review reports add a **coverage line**: "3 of 12 impacted items have no endpoint telemetry (2 agent missing, 1 unknown)".
- Exposure lists flag exposed items whose `cloud_control_plane` or `endpoint` coverage is neither `covered` nor `queryable_at_source`. A blind spot that is also exposed is a top finding. Signals that are queryable at source are listed separately on the row (`queryable_at_source`), not as blind spots.
- The coverage-gaps report lists items with no identity telemetry visibility. Items that are `queryable_at_source` are returned in a separate list, with a note that they are not blind spots.
- Blast-radius coverage lines count `queryable_at_source` items apart from items with no coverage.
- The confidence model doesn't fold coverage into `confidence`. Coverage is about *visibility*, confidence is about *whether the item is real and correct*. Both are shown side by side.

---

## 3. Partition key design (re-checked for Cosmos DB for NoSQL)

### 3.1 The rules Cosmos DB for NoSQL plays by (Microsoft Learn [M2][M3][M5])
- **The partition key is chosen when a container is created, and it can't be changed in place.** Changing it means copying the data to a new container [M3]. Hierarchical keys can likewise only be set when a container is created [M2]. So this section is a one-time decision.
- **A logical partition** (all items with one key value) holds at most **20 GB**. Physical partitions split automatically at 50 GB or 10,000 RU/s [M2][M3]. At our size (≈ 1–3 GB of estate data) each container sits on **one physical partition**, so even cross-partition queries are a single backend call at first.
- **A point read** (by `id` and partition key) of a ≈1 KB item costs ≈ **1 RU** [M5]. A query that names one partition key goes to one partition. A query without one fans out to every physical partition.
- **Transactional batch works only within one logical partition** (ACID, at most 100 operations, 2 MB and 5 seconds) [M1]. Anything that must change atomically has to share a partition key.
- Microsoft's general advice is a **high-cardinality** key that spreads data and writes evenly, and that appears in most query filters [M3].

### 3.2 Three containers, the same partition styles

| Container | Holds | `pk` style | Why |
|---|---|---|---|
| `frameworks` | T0 shelves, T1 crosswalks, registry (pointers, ChangeSets, Approvals, ApprovalPolicy, SourceTrust) | **One partition per framework version**: `attack-ent@v20.0`, `xw:cosai-xm@0.6`, `registry` | Small, read-mostly data (under 1 GB in total). The partition is the lock, retention and **transaction** unit. Pointer flips must be atomic, so they all share the `registry` partition (§2.5). This is a **deliberate exception** to the high-cardinality advice, which targets large, evenly written data, and the 20 GB cap is far away. |
| `tools` | T2 tool cards and servers; derived T2 edges such as `detected_by`, `implemented_by`, `emitted_by_tool` | Cards: `tools:<domain>`. Derived edges: the **framework item they hang from** (e.g. `attack-ent@v20.0:T1059.001`) | Hundreds of cards, grouped for listing. Putting the derived edges under the framework item's ID makes "technique → tools" one single-partition query, without touching the locked T0 shelf. |
| `estate` | T3 estate, A&A and EA items | **Each vertex is its own partition: `pk = id`** | See 3.4 |

**Why three, not one:** the MCP server now walks hop by hop in code, so a walk can cross containers as easily as partitions. Separate containers give us:
- Entra RBAC scoped to a container: framework-only agents never get read access to the sensitive estate map;
- an index policy per container (§3.9);
- separate autoscale limits, so a heavy estate sync can't slow down framework lookups;
- the option to mirror only `estate` to Fabric later (§3.10).

The cost is a small throughput floor per container (§4). Splitting further (e.g. A&A in its own container) stays possible later without a reload, because each item's `pk` value doesn't change.

### 3.3 Shortcut edges
Shortcut and mirror edges **no longer sit inside T0 shelves**. A derived edge lives in its owner's place:
- T2 edges go in `tools`, under the framework item's ID;
- T1 edges (e.g. OCSF class `carries_field` RFC field) go in the crosswalk partition (`xw:cosai-xm@0.6`);
- T3 mirrors go with their source estate item.

They still carry `derived=true` and `owner_tier=T1|T2|T3`, are rebuildable at any time, and are ignored by loaders and lock checks. A T0 shelf now holds only what its publisher published, so its manifest hash covers exactly that.

### 3.4 Estate partitioning: why `pk = id` still wins

**Plain-words version:** give every asset its own drawer, and file each link in the drawer of the item it starts from. Walking is then "open drawer, read its links, open the next drawers". However scattered the items are, each step is a small, targeted read. Blast radius and exposure questions cut across teams, zones and systems, so no grouping would keep a whole walk in one drawer anyway.

| Option | Good | Bad | Verdict |
|---|---|---|---|
| **A. `pk = id` (each vertex and its out-edges in its own partition)** | Highest cardinality; spreads evenly; every hop is a single-partition query; **a vertex and its own edges can be written in one transaction**; no "move" problem | "List all X" queries fan out (one physical partition at this size, so cheap; or start from a hub) | **Pick** |
| B. By system / authorization boundary | Groups SSP items | Shared infrastructure belongs to many systems. When boundaries change, every moved item must be deleted and re-created with its edges, because the key is immutable | No |
| C. By network zone | Groups exposure queries | Few values; moves when re-zoned; walks cross zones | No |
| D. By owner team | Fits team views | Reorganizations force re-keys | No |
| E. Hash buckets | Even spread | Loses the per-vertex transaction and the clarity | No |
| F. One big "estate" partition | Simple; one transaction scope | 20 GB cap; write hot spot | No |
| G. **Hierarchical key** (see below) | Prefix routing | No gain for per-vertex walks; see below | Not now |

**Hierarchical partition keys (HPK), re-checked for NoSQL.** HPK allows up to three key levels (e.g. `/tier` → `/pk` → `/id`). A query on a prefix goes only to the partitions that hold that prefix, and a prefix can grow past 20 GB [M2].
- *Estate `[/pk, /id]`* would lift the 20 GB cap per vertex. A vertex with even 100k out-edges is ≈ 50 MB, so the cap is not a risk. The full key (both levels) would be needed for a transactional batch, which breaks "vertex + its edges in one batch". **No.**
- *Estate `[/tier or /kind, /pk]`* would route "list all `ExposurePoint`s" to a subset of partitions. Microsoft advises high cardinality at the **first** level [M2], and these first levels have about 10 values. At one physical partition there is nothing to route around. **No.**
- *Frameworks `[/pk, /id]`* would let a shelf exceed 20 GB. Shelves are well under 100 MB. It also stops a loader batch from covering the whole shelf with one lock check, because batches need the full key. **No.**

**Verdict:** single-level `/pk` in all three containers. **Revisit only if** a shelf passes 5 GB, a single vertex passes 1 GB of edges, or a future tenant / site split appears (e.g. per-site OT estates needing `[/site, /pk]`). That would need a new container and a copy job [M2], which is a known, bounded migration.

**Identity items** use the same rule, with the reasons in §2.11.

**Required companions:** mirror edges (`impacts`, `exposes`, `zone_contains`, `changed_by`, `implements_for`, and `privileged_on`, `has_member`, `owned_by_principal`), so every common walk reads only the current item's own partition (§2.10). Without them, a reverse hop is a cross-partition query on `dst`.

### 3.5 Hub vertices
Some items, such as DNS, Active Directory, the core network or the internet zone, connect to almost everything.
- They carry `is_hub=true`, copied onto their incoming edges as `dst_is_hub`. Blast-radius templates **report** them but don't expand through them, by default.
- "Everything depends on DNS" is true but buries the useful answer. A separate template covers "DNS itself goes down".
- Size check: 50k edges × 0.5 KB ≈ 25 MB in the hub's partition, far below 20 GB. A hub's edges are read page by page, and the fan-out cap (§5) stops a walk from reading all of them.

### 3.6 Portability principle
- **The schema is the portable asset** (§3.7). Queries are code: each template in the read-only MCP server has its plain-English intent, its parameters, its caps, and its **expected answers on the synthetic estate**. Those expected answers are the acceptance tests for any future store (Fabric GQL, AGE / openCypher, a TinkerPop store).
- **Keep the Cosmos-specific parts thin.** All store calls go through one small module (`out_edges`, `read_vertices`, `execute_batch`). Templates use only those, plus plain Python. A move to another store means rewriting that module and the queries in it, not the templates' logic or the schema.
- **SQL stays simple:** filters, `ARRAY_CONTAINS`, `IN`, `TOP`. No stored procedures, triggers or user-defined functions. All parameters are passed as `@parameters`, never string-built from agent input (OWASP API / LLM injection guidance [W14][W16]).
- **Tests:** logic tests against an in-memory stand-in (`tests/test_traverse.py`). Inside your organization, the same tests should also run against the Cosmos emulator or a test account, recording RU per template.
- **SDK and runtime:** `azure-cosmos` **≥ 4.17.1** (Sep 16, 2026) with `azure-identity` [M11]. The changelog strongly recommends ≥ 4.16.3, and a 4.16.0 bug (queries with a full partition key were scanned instead of routed) was fixed in 4.17.0 [M11], so pin ≥ 4.17.1. The SDK lists Python 3.9–3.13; **use Python 3.13**. Tested here (install, import, sketch tests; no server): 4.17.1 also installs on Python 3.14.9 and the sketch tests pass, but 3.14 isn't listed yet, so move to it when the SDK lists it. The APIs used (`query_items` with `response_hook`, `read_items`, `execute_item_batch`, `patch_item`) are all present in 4.17.1 (checked).

### 3.7 Store-neutral schema spec

**The idea:** the schema is written once, in a neutral file, and everything else is generated from it. Rebuilding a graph somewhere else then means running generators and loaders, not redesigning.

**Format.** A YAML file, `schema/atlas-schema.yaml`, written in **LinkML**. LinkML is an open modeling language for data schemas, and its standard tools generate JSON Schema, Python data classes, SHACL / OWL and documentation [W27]. **Decision: LinkML.**

**What the spec holds:**
- Every vertex label: tier, **container**, properties (type, required or optional, allowed values), ID pattern, `pk` rule and which properties are indexed.
- The **document envelope** (§2.10): `doc_type`, edge fields (`src`, `src_pk`, `dst`, `dst_pk`), which target fields are copied onto edges, and the control documents (`pointer`, `shelf`, `change_set`, `approval`).
- Every edge label: allowed from → to labels, properties, whether it is a mirror or derived edge (and of what), and its ArchiMate / CSDM / OSCAL meaning.
- The common property groups: provenance (PROV-O), valid time (§2.5), confidence (§2.9), SoR pointer.
- Enumerations: IR 8477 relations, coverage values, confidence bands, `dep_type`, `evidence_kind`.
- Mappings to outside models: CSDM class, ArchiMate element, OSCAL assembly, ATT&CK STIX type, OCSF object. These let importers and exporters be generated or checked.
- A spec version (`schema@3.0.0`: the NoSQL document envelope is a major change). Every loaded item records `schema_version`.

**What is generated from it:**

| Output | Used by |
|---|---|
| JSON Schema per label | Loaders and sync pipelines validate every item before it is staged |
| Python data classes | Loaders, the reconcile job, MCP servers |
| Cosmos NoSQL indexing policies (§3.9) and container settings (three containers, `/pk`) | Infrastructure as code |
| Document-envelope rules and copied-field lists | Loaders, sync jobs, the mirror job |
| Mirror-edge rules | The job that rebuilds `impacts`, `exposes` and the other mirrors |
| Docs and diagrams | People, plus the EA team |
| Future store DDL (e.g. a Fabric graph model over mirrored tables, an AGE / PostgreSQL schema, or a TinkerPop schema) | A migration, if it ever happens |
| A neutral export (one JSON Lines file of vertices and one of edges per partition, with `schema_version`) | Backups, archive snapshots and moves to another store |

**Rules:**
- Schema changes are ChangeSets that the build owner approves, like T0 changes.
- Changes only add things (new labels, edges or optional properties) unless a major version is approved. That keeps the "extend without reload" promise in §2.7.
- A CI check fails the build if a loader, query template or index policy uses a label or property that is not in the spec, or if a template filters on a path that isn't indexed.


**LinkML schema notes (spec version `schema@3.1.0`, additive only):**
- **New classes (T3 identity, container `estate`, `pk = id`):** `IdentityStore`, `UserAccount`, `ServicePrincipal`, `ManagedIdentity`, `Group`, `IdentityRole`. `Device` gains the slots `entra_device_id`, `join_type`, `is_compliant`, `is_managed`, `device_kind`.
- **New edge classes:** `in_store`, `member_of`, `assigned_role`, `owns`, `signs_in_to`, `uses_device`, `manages`, `identity_of`, `represents`, `same_identity_as`, `telemetry_coverage`. Mirrors: `privileged_on`, `has_member`, `owned_by_principal`. Each has `mirror_of` / `derived` annotations, so the mirror job is generated.
- **New registry class:** `CoverageExpectation` (label, optional `ci_class` / zone filter, `signal`, candidate tool cards).
- **Tool card slots (T2):** `card_kind`, `license_required`, `retention_native`, `typical_latency`, `normalization`, `asim_schema`, `ocsf_targets` (integer list, validated against the loaded OCSF shelf), `cloud_availability`, `mcp_coverage`, `facts_checked_at`, `facts_source`.
- **New enums:**
  - `assignment_type` (`active_permanent`, `active_time_bound`, `eligible`);
  - `membership_kind`;
  - `role_kind`;
  - `signal` (§2.12);
  - `coverage_status` (`covered`, `partial`, `not_covered`, `unknown`);
  - `coverage_reason`;
  - `card_kind`;
  - `normalization` (`native`, `asim`, `ocsf`);
  - `sor` adds `entra`, `oci-iam`, `ad`, `azure-rbac`.
- **Indexed paths added (§3.9):** `/cov_*` summary slots, `/coverage_gaps`, `/props/signal`, `/props/status`, `/assignment_type`, `/is_privileged`.
- **Rule checks generated from the spec:**
  - `signs_in_to` may not carry per-event data;
  - no slot may hold a secret or credential value (`credential_kinds` holds names only);
  - every `ocsf_targets` value must exist in the pinned OCSF shelf.
- **Classification annotation:** every T3 class is tagged `classification: restricted`. The generator refuses to emit a Fabric mirroring config for those classes.

### 3.8 Store decision

**Phase 2 targets Azure Cosmos DB for NoSQL.** Traversals run hop by hop in the read-only MCP server's code.
- **Layout:** vertex and edge documents (§2.10), in three containers (§3.2) with the partition keys in §3.1–3.5.
- **Unchanged:** the confidence model (§2.9), approvals (§2.6), the LinkML schema spec as the single source of truth (§3.7), snapshots (§2.5) and the roadmap .
- **Later, optional:** Fabric mirroring plus Fabric Graph or SQL analytics (§3.10).
- **No longer planned:** Cosmos DB for Gremlin (superseded), and the optional bake-off (not needed).
- The evidence is in `STORE-COMPARISON.md`.

### 3.9 Indexing policy and background jobs

**Indexing (generated from the LinkML spec, `indexed: true` per property):**
- Each container **excludes everything (`/*`) and includes only the paths that templates filter or sort on**: `/doc_type`, `/label`, `/pk`, `/src`, `/dst`, `/valid_from`, `/valid_to`, `/confidence_band`, `/dep_type`, `/status`, `/key` and a few label-specific paths (e.g. `/publication`, `/coverage`, `/field_tier` in `frameworks`).
- Long text (`summary`, `description`) is never indexed. This keeps write RU down: Microsoft quotes ≈ 5.5 RU to insert a 1 KB item with no indexing, and every indexed path adds to that [M6][M7].
- **CI check:** a template that filters on a path that isn't indexed fails the build.

**Background jobs (inside your organization; all writes through approved identities, §8):**

| Job | Reads | Writes | Notes |
|---|---|---|---|
| Mirror job | `estate` / `tools` change feed (latest-version mode) [M9] | Mirror edges and copied target fields | Azure Functions Cosmos DB trigger, or a Python worker on the change-feed pull model with saved continuation tokens. Idempotent (deterministic IDs). |
| Mirror rebuild | All primary edges | All mirrors | On demand or weekly; proves mirrors are derived |
| Reconcile / confidence | Estate items + `SourceTrust` | Changed scores only (§2.9) | Nightly, after the syncs |
| Snapshot export | Whole `estate` container | Immutable Blob (JSON Lines) | Nightly, throttled (§2.5, §4) |
| Impact-set precompute | Critical services and hubs | Derived `impact_set` documents | Optional |

### 3.10 Fabric mirroring as an optional later analytics layer

**What it gives:** a near-real-time copy of chosen containers in OneLake (Delta tables). The EA, A&A and reporting teams can then use SQL, Power BI, or a Fabric Graph (GQL) model for wide analytical questions, without spending Cosmos RU. It is read-only, and the MCP server keeps using Cosmos.

**Prerequisites and limits (Microsoft Learn, read Oct 29, 2026 [M8][S16]):**
- **NoSQL accounts only.** (Another reason the store choice matters.)
- **Continuous backup** (7- or 30-day) must be on, and once it's on it can't be turned off. Multi-region-write accounts aren't supported. The 7-day tier has no backup-storage charge [M13], so the plan turns it on from day one.
- **Source authentication:** read-write keys or Entra RBAC only. Read-only keys and managed identities aren't supported. With key auth off, that means an Entra identity with a role on the account. **[check the exact role at the time]**
- **Private networking:** accounts behind private endpoints are supported through a VNet data gateway. **OneLake itself doesn't support private endpoints or customer-managed keys for mirrored data.** That is a classification decision for the estate map.
- Nested JSON becomes JSON strings (hence the flat properties, §2.10). Deletes are reflected; TTL-based deletes are not.
- Fabric Graph's query API was still beta and not for production at our last check [S6]. Start with SQL and Power BI over the mirrored tables, and add the GQL view later.

**Decision gate:** once the first capabilities are in use, if the EA / A&A teams need wide analytics. Mirror `frameworks` freely (public data). **Estate: not mirrored for now** (estate data is restricted). Revisit only with the build owner's explicit approval of the OneLake handling.

---

## 4. RU cost model (re-estimated for NoSQL; **ESTIMATES. Validate with request-charge readings in testing.**)

**Unit costs used (Microsoft guidance [M5][M6], then our assumptions):**
- A point read of a 1 KB item ≈ 1 RU.
- A query costs ≈ 1 RU per 1 KB of items it returns, plus a small fixed cost per call (assume ≈ 2–3 RU).
- An insert of a 1 KB item ≈ 5.5 RU unindexed, so assume ≈ 7–9 RU with our lean index. A replace costs about twice an insert.
- Edge documents ≈ 0.5 KB; vertices ≈ 1 KB.

### 4.1 Framework and tool containers
- About 30k vertices and 120k edge documents, under 1 GB in total.
- First load ≈ 30k × 9 + 120k × 6 ≈ **1–1.5M RU**. A new framework version ≈ 0.1–0.4M RU.
- Agent lookups: technique → tools ≈ 5–15 RU (one single-partition edge query plus a `read_items` of the cards); OCSF class → fields ≈ 3–10 RU; D3FEND → tools ≈ 10–30 RU (four small queries).
- At 10k queries/day, mostly lookups ≈ **0.1–0.3M RU/day**. Cache T0 answers and registry pointers (≈ 60 s) in the MCP server.

### 4.2 Estate container

**Size assumptions [confirm for your estate]:**
- 100k–500k vertices, and 1–3M edge documents with mirrors included.
- ≈ 1–3 GB, which is one physical partition.
- 1–5% of items change per day.

| Operation | Est. RU | How it is spent |
|---|---|---|
| Direct lookup of one CI | 1–2 | Point read |
| One hop from one item (its edges, one label) | 3–6 | Single-partition query |
| Exposure list (a), ≈ 2k exposure points | **≈ 1.5–5k** | Zone partition (≈ 2k edges) + `exposes` edges (frontier queries) + `read_items` of ≈ 2k items. Higher than an earlier guess, because it returns every row. **Cache it for 5–15 minutes**, or precompute it nightly, since it changes daily. |
| Blast radius (b), 4 hops, hard dependencies, ≈ 200 items reached | **≈ 300–1,000** | ≈ 4–8 frontier queries reading ≈ 200–400 edge docs (≈ 100–200 RU), plus ≈ 200 point reads for the result (≈ 200 RU) |
| Blast radius worst case (1–3k items) | 3–10k | Capped by visit limit, fan-out limit, hub rule and the RU budget (§5) |
| Change review (c), per changed CI | ≈ 0.5–3k | Own-partition query, two bounded walks, controls, clashes |
| Precomputed impact set (nightly, top-N services) | Read 2–10 | Optional |
| Identity sub-domain: first load ≈ 1–1.5M docs | ≈ 7–10M RU | Plus daily membership / role deltas ≈ 0.2–1M RU; `signs_in_to` rewritten at most daily per pair |
| Coverage job, nightly | ≈ 0.3–1.5M RU | Writes only when a status changes |
| (d) Coverage-gap query | ≈ 50–1,000 | Depends on how many gaps it returns; cache 15 min |
| Initial estate load | ≈ 500k × 9 + 3M × 6 ≈ **20–30M RU** | ≈ 1.5–2 h at 4,000 RU/s |
| Daily sync deltas + mirror upkeep | ≈ **1–4M RU/day** | Replaces ≈ 2× an insert; the mirror job adds ≈ 30–50% |
| Reconcile / confidence | ≈ 0.2–1M RU/night | Writes only on band changes (§2.9) |
| Nightly snapshot export | ≈ 1.5–3.5M RU/night | Full read of 1–3 GB. Spread over 2–3 hours (≈ 300–500 RU/s). Fallback if this cost bites: a weekly full export plus daily change-feed deltas. |

**Daily total (estimate):** queries ≈ 0.4–1.5M RU, plus overnight jobs ≈ 3–9M RU.

**Throughput and cost (autoscale; US East list prices from the Azure Retail Prices API, Oct 29, 2026: $0.012 per 100 RU/s per hour for autoscale, $0.25 per GB-month storage [S12]; **check the organization's region and agreement**):**

| Container | Autoscale max | Floor (10%) |
|---|---|---|
| `frameworks` | 1,000 RU/s | 100 |
| `tools` | 1,000 RU/s | 100 |
| `estate` | 4,000 RU/s | 400 |

- Autoscale bills each hour at the highest RU/s reached, between 10% and 100% of the max [W31].
- **Floor ≈ $52/month** (600 RU/s around the clock).
- **Ceiling ≈ $520/month** (all three at max, 24/7).
- **Expected ≈ $150–250/month:** night jobs near the estate max for ≈ 3 h, daytime bursts to ≈ 1,000–2,000 RU/s from heavy queries, plus storage (≈ $2–3).
- A single 5k-RU query reaches its RU budget before it can throttle others.
- **Serverless** ($0.25 per million RU [S12]) would cost ≈ $25–80/month at this volume, but it is single-region only and bursts to 5,000 RU/s per physical partition [M12]. **Use it for dev / test and Phase 2 measurement; use autoscale for production.**

**Confidence model cost (estimate):** about 150–300 extra bytes per item. Freshness is not rewritten daily: the MCP server shows the age of `last_observed` live. A full rescore after a rules change ≈ 5–10M RU, so run it in the sync window.

**Cheap wins:** cache T0 and exposure answers; hub rule; per-template caps; lean index policy; copied target fields on edges (fewer reads); `read_items` instead of one point read per item; and optional precomputed impact sets.

---

## 5. Example traversals (NoSQL queries + MCP server code)

**How a traversal works now.** The read-only MCP server runs each template as a short Python function. Each hop is one parameterized NoSQL query against the partitions on the current frontier, returning their current edge documents. For a single item that is a single-partition query. For a frontier, the partition keys are sent in chunks of 50 (`c.pk IN (…)`), which is still one backend call while each container sits on one physical partition (§3.1).

The server keeps:
- a **visited set** (no cycles, like `simplePath` + `dedup`);
- **hop, visit and fan-out caps** per template;
- an **RU budget**, added up from the `x-ms-request-charge` header through the SDK's `response_hook`.

It then reads the result items in bulk with `read_items` and works out **path confidence** (weakest link, §2.9). Version strings below are examples. The registry pointer resolves "current", and the MCP server caches it for about 60 seconds.

**Status of the code.** The implementation is `src/atlas_kg/traverse.py`, with logic tests in `tests/test_traverse.py`. The tests run against an **in-memory stand-in** (`src/atlas_kg/memstore.py`) that applies the same filters. They prove the walking logic: caps, hubs, cycles, valid time, bands and the union / dedup. They don't prove Cosmos SQL syntax or RU costs; that needs a test on a real account or the emulator. Excerpts follow.

**Shared pieces**
```python
# One hop: current out-edges of the given partitions (sketch; azure-cosmos >= 4.17.1, Python 3.13)
EDGE_SQL = ("SELECT c.src, c.src_pk, c.dst, c.dst_pk, c.dst_label, c.dst_name, c.dst_is_hub, "
            "c.label, c.via, c.dep_type, c.confidence, c.confidence_band, c.props FROM c "
            "WHERE c.doc_type = 'edge' AND ARRAY_CONTAINS(@labels, c.label) "
            "AND c.valid_from <= @as_of AND c.valid_to > @as_of "
            "AND ARRAY_CONTAINS(@bands, c.confidence_band) AND c.pk IN (@p0, @p1, …)")

@dataclass
class Limits:            # set per template, never one global default
    max_hops: int = 4; max_visits: int = 300; max_fanout: int = 200
    ru_budget: float = 3000.0; expand_hubs: bool = False

def walk(container, start_id, start_pk, labels, *, limits, bands, as_of, dep_types=None):
    seen, frontier = {start_id}, [start_pk]
    for hop in range(1, limits.max_hops + 1):
        per_src, nxt = Counter(), []
        for e in out_edges(container, frontier, labels, as_of=as_of, bands=bands, dep_types=dep_types):
            per_src[e["src"]] += 1
            if per_src[e["src"]] > limits.max_fanout: note_truncated(e["src"]); continue
            if e["dst"] in seen: continue
            seen.add(e["dst"]); record(e, hop)                      # parent, via, edge confidence
            if e["dst_is_hub"] and not limits.expand_hubs: report_hub(e["dst"])
            elif hop < limits.max_hops: nxt.append(e["dst_pk"])
            if len(seen) > limits.max_visits: return stopped("max_visits")
        frontier = nxt                                               # BudgetExceeded -> stopped("ru_budget")
```
`valid_to` uses `"9999-12-31"` for open facts, so `valid_to > @as_of` works as a plain string comparison on ISO-8601 values. Every template takes `as_of` (default: now) for "what was true on date D". "What did we believe on date D" reruns the same function against snapshot D (§2.5).

**Q1. Technique → tools that detect it, and how to call them** (the MCP gateway decides permission; the card only hints)
```sql
-- container: tools; single partition = the technique's ID
SELECT c.dst, c.dst_pk, c.props.how FROM c
WHERE c.pk = @tech AND c.doc_type = 'edge' AND c.label = 'detected_by'
  AND c.valid_to > @now                           -- @tech = 'attack-ent@v20.0:T1059.001' via the registry pointer
```
Then `read_items` of the cards (`id`, `pk = tools:<domain>`), keeping `status = 'active'`. The result returns `tool_name`, `mcp_server`, `how`, `call_template`, `requires_approval_hint` and `gateway_tool_ref`. Two calls, ≈ 5–15 RU. The T2 sync owns the `detected_by` edges and rewrites them for each live ATT&CK version, so "previous" queries work too.

**Q2. OCSF class → RFC fields it can carry**
```sql
-- container: frameworks; single partition = the crosswalk set (T1 owns these edges)
SELECT c.dst AS field, c.dst_name AS name, c.props.coverage AS coverage FROM c
WHERE c.pk = 'xw:cosai-xm@0.6' AND c.doc_type = 'edge' AND c.label = 'carries_field'
  AND c.src = @cls AND c.valid_to > @now          -- @cls = 'ocsf@1.9.0:class:6003'
```

**Q3. D3FEND countermeasure → our tools** (direct, or through artifact → OCSF class → tools that emit it)
```python
d3 = f"d3fend@{current('d3fend')}:D3-NTA"
direct  = out_edges(tools, [d3], ["implemented_by"])                         # T2-owned, partition = d3
arts    = out_edges(frameworks, [f"d3fend@{v}"], ["analyzes"], where="c.src = @d3")   # publisher data
classes = out_edges(frameworks, [recorded_by_xw], ["recorded_by"], where="ARRAY_CONTAINS(@arts, c.src)")
via     = out_edges(tools, [c["dst"] for c in classes], ["emitted_by_tool"])  # partition = OCSF class ID
return dedup(direct as "direct", via as "via_artifact")                       # ≈ 4 small queries, 10–30 RU
```

**Q4. ATLAS technique → CoSAI detections and the fields they need** (three single-partition queries)
```sql
-- 1) frameworks, pk = 'xw:cosai-ad@0.6': label 'tagged_on', c.src = @atlas_tech           -> corpus attacks
-- 2) frameworks, pk = 'cosai-rfc@0.6':   label 'caught_by', ARRAY_CONTAINS(@attacks, c.src) -> patterns
-- 3) frameworks, pk = 'cosai-rfc@0.6':   label 'pattern_requires', ARRAY_CONTAINS(@patterns, c.src) -> fields
SELECT c.src, c.dst, c.dst_name FROM c
WHERE c.pk = @pk AND c.doc_type = 'edge' AND c.label = @label AND ARRAY_CONTAINS(@srcs, c.src)
```

**Q5. MUST fields OCSF can't carry, and the asks that would fix them** (one partition, two queries)
```sql
SELECT c.id, c.field_key, c.gap FROM c
WHERE c.pk = 'xw:cosai-xm@0.6' AND c.doc_type = 'vertex' AND c.label = 'Correspondence'
  AND c.publication = 'ocsf' AND c.coverage = 'none' AND c.field_tier = 'MUST'
-- then: same partition, label 'closed_by', ARRAY_CONTAINS(@ids, c.src) -> ask IDs, grouped in code
```

**Q6. What is current and previous for ATT&CK, and is it locked?**
```python
ptr = frameworks.read_item("fw:attack-ent", partition_key="registry")           # 1 RU
shelves = frameworks.read_items([("_shelf", f"attack-ent@{ptr['current']}"),
                                 ("_shelf", f"attack-ent@{ptr['previous']}")])   # locked, manifest hash
```

**(a) Which assets are publicly exposed?**
```python
eps  = out_edges(estate, ["zone:internet"], ["zone_contains"], bands=ALL)        # one partition (hub)
eps  = [e for e in eps if e["dst_label"] == "ExposurePoint"]                     # address/port in e["props"]
rows = out_edges(estate, [e["dst_pk"] for e in eps], ["exposes"], bands=ALL)     # frontier queries
items = read_items(estate, {(r["dst"], r["dst_pk"]) for r in rows})              # name, owner, sor_url, band, why
return sorted(rows, key=weakest_band_first)
```
Every row carries its confidence band and reasons. There is **no confidence filter on purpose**: exposure seen only by the external scan (`not_in_cmdb`) is the most urgent kind. The sort puts the weakest first, and that is the **(a2) "needs correlation"** view. Variant: "…and which business services sit behind them": walk `impacts` from each item with `max_hops = 2` and keep `dst_label in ('ServiceInstance', 'BusinessService')`. Cost ≈ 1.5–5k RU (§4.2), so cache it.

**(b) If asset X goes down, what else is impacted?** Bounded depth, hard dependencies, hubs reported but not expanded.
```python
def blast_radius(estate, start_id, *, min_band="medium", dep_types=("hard",),
                 limits=Limits(max_hops=4, max_visits=300, max_fanout=200, ru_budget=3000), as_of=None):
    res   = walk(estate, start_id, start_id, ["impacts"], limits=limits,
                 bands=("high", "medium", "low"), as_of=as_of, dep_types=dep_types)
    verts = read_items(estate, [(r.id, r.pk) for r in res.reached])               # ≈ 1 RU each
    path_confidence(res, verts)                                                   # weakest link, §2.9
    return {"impacted": [r for r in res if band(r.path_conf) >= min_band],        # e.g. high/medium
            "possible": [r for r in res if band(r.path_conf) < min_band],         # "12 more possible (low)"
            "hubs_not_expanded": res.hubs, "fanout_truncated": res.truncated,
            "stopped": res.stopped, "ru": res.ru, "band_mix": …}
```
- One walk replaces two separate runs: `low` links are followed once, and each result is sorted into "impacted" or "possible" by its path band.
- *Explanation variant:* each reached item keeps its `parent` and `via`, so the server can return the full path ("why is this hit?").
- *Business-service rollup:* keep items with `label = 'BusinessService'`.
- Caps: blast radius allows up to 6 hops when asked, never more. If `stopped` is set, the answer says so ("stopped at 300 items; partial").
- Note: breadth-first search keeps the *shortest* path to each item, not always the *strongest*. That is a conservative simplification: it can understate an item's confidence, never overstate it. 

**(c) Review a proposed change for dependencies and risks**
```python
for ci in out_edges(estate, [change_id], ["changes"]):                            # CIs the change touches
    own  = out_edges(estate, [ci["dst_pk"]], ["exposed_via", "implements_for", "observed_by"])  # 1 query
    hard = walk(estate, ci["dst"], ci["dst_pk"], ["impacts"], limits=Limits(max_hops=3), dep_types=("hard",))
    anyd = walk(estate, ci["dst"], ci["dst_pk"], ["impacts"], limits=Limits(max_hops=5))
    ctrl = out_edges(estate, [e["dst_pk"] for e in own["implements_for"]], ["implements"])  # -> 800-53 IDs
    clash = [e for e in out_edges(estate, one_hop(anyd) + [ci["dst_pk"]], ["changed_by"])
             if e["dst"] != change_id and e["props"]["state"] == "scheduled"]
    report.append(hard_downstream=len(hard), business_services=labels(anyd, "BusinessService"),
                  exposure=own["exposed_via"], controls=ctrl, monitoring=own["observed_by"],
                  overlapping_changes=clash, ci_band=ci["confidence_band"])
return {"confidence_line": …, "cis": report, "advisory_only": True}
```
Because a CI's own edges all sit in its partition, exposure, controls and monitoring come from **one** query per CI.

The report opens with a **confidence line**: how many changed CIs, and how much of their downstream, is high / medium / low. When confidence is low it says "no *known* impact", never "no impact".
Each changed CI is checked for:
- **Downstream impact:** how many items depend on it, and which business services it feeds.
- **Exposure:** does it face the internet?
- **Controls:** which 800-53 controls it helps implement. NIST CM-4 (Impact Analyses) says: "Analyze changes to the system to determine potential security and privacy impacts prior to change implementation" [W20].
- **Monitoring:** which tools watch it. Losing them means losing visibility.
- **Clashes:** other scheduled changes on things it impacts.

The agent then pulls **live** details through T2 tools: the current config from the system of record, and the diff against `has_baseline`. The output is **advice to the change board, not an approval**.

**(d) Which assets have no identity telemetry coverage?** (dashboard and agent query)
```sql
-- container: estate; cross-partition, one indexed filter (cov_identity_auth is in the index policy)
SELECT c.id, c.label, c.name, c.owner_ref, c.criticality, c.confidence_band,
       c.cov_identity_auth AS status, c.coverage_gaps
FROM c
WHERE c.doc_type = 'vertex'
  AND ARRAY_CONTAINS(@labels, c.label)              -- e.g. ['UserAccount','ServicePrincipal','ManagedIdentity','Compute','BusinessApplication']
  AND c.valid_to > @now
  AND (NOT IS_DEFINED(c.cov_identity_auth) OR c.cov_identity_auth != 'covered')
```
```python
rows = query(estate, SQL_D, labels=IDENTITY_RELEVANT, now=now_iso())             # ≈ 1 RU per KB returned
for r in rows:
    r["status"] = r.get("status") or "unknown"                                    # never-evaluated counts as unknown
    r["why"] = [g.split(":", 1)[1] for g in r.get("coverage_gaps", []) if g.startswith("identity_auth:")]
by_reason = Counter(w for r in rows for w in (r["why"] or ["not_evaluated"]))      # license_gap, not_onboarded, …
return {"items": sorted(rows, key=lambda r: (CRIT[r["criticality"]], r["status"])),
        "by_reason": by_reason, "by_label": Counter(r["label"] for r in rows)}
```
- **Drill-down:** for one item, read its `telemetry_coverage` edges (single partition: `c.pk = @id AND c.label = 'telemetry_coverage'`). Each row shows the source, status, reason, evidence and last event.
- **Dashboard tile:** "Identity telemetry coverage". A stacked bar of covered / partial / not covered / unknown per label, a list sorted by criticality, and the top reasons (e.g. "1,240 service principals: license gap, sign-in logs need P1/P2").
- **Wording rule:** the tile is titled "not covered", never "inactive".

**Limits that replace the Gremlin ones (superseded: 32 `repeat()` loops, 30-second traversal timeout [W28]).** Each NoSQL call is short. The template's caps (hops ≤ 6, visits, fan-out, RU budget) plus an overall time limit in the MCP server (suggested 10 s) bound every answer. This answers OWASP API4 / LLM10 on unbounded consumption [W14][W16].

---

---

## 6. What runs where

- **On any workstation (no organization data):** design, the schema spec, template code, logic tests against an in-memory stand-in, synthetic estate samples under `examples/synthetic/`, and the public framework loaders (`tools/fetch_sources.py`, `atlas-load build`).
- **Inside your organization:** the cloud account, real tool cards, estate sync pipelines, gateway integration and every real query. Test the templates against the Cosmos emulator or a test account first, recording RU and p95 latency per template, and confirm the batch and lock mechanics (§2.5).

---

## 10. Web sources

- [W1] ServiceNow, CSDM 5 white paper (domains, service types; Service Instance replaces Application Service). Community copy: https://www.servicenow.com/community/s/cgfwn76974/attachments/cgfwn76974/common-service-data-model-kb/744/2/CSDM%205.pdf
- [W2] ServiceNow docs, CSDM term definitions: https://www.servicenow.com/docs/r/yokohama/servicenow-platform/common-service-data-model-csdm/csdm-term-definitions.html
- [W3] The Open Group, ArchiMate 4 Specification (released Apr 27, 2026): https://pubs.opengroup.org/architecture/archimate4-doc/ and announcement https://www.opengroup.org/The-Open-Group-Announces-ArchiMate%C2%AE-4-Specification (3.2 relationship chapter kept for reference: https://pubs.opengroup.org/architecture/archimate3-doc/ch-Relationships-Between-Core-Layers.html)
- [W4] Summaries of the 3.2 → 4 changes (secondary sources): https://meta.linked.archi/docs/guide/archimate/archimate-3.2-vs-4.0/ and https://bizzdesign.com/blog/archimate-4-changes
- [W5] NIST OSCAL releases (v1.2.0 Dec 12, 2025 adds Control Mapping; v1.2.1 Mar 6, 2026; v1.2.2 Apr 30, 2026; **v1.2.3 Aug 6, 2026 ET**, newest): https://github.com/usnistgov/OSCAL/releases
- [W6] NIST OSCAL Control Mapping model (IR 8477 relations, provenance): https://pages.nist.gov/OSCAL/learn/concepts/layer/control/mapping/
- [W7] NIST OSCAL Component Definition model: https://pages.nist.gov/OSCAL/learn/concepts/layer/implementation/component-definition/
- [W8] NIST OSCAL POA&M model: https://pages.nist.gov/OSCAL/learn/concepts/layer/assessment/poam/
- [W9] MITRE ATT&CK updates (v20.0 Oct 13, 2026; v19.2 Aug 2026; v20 counts of detection strategies, analytics, data components and ICS assets): https://attack.mitre.org/resources/updates/
- [W10] MITRE D3FEND ontology resources (1.6.0, Aug 31, 2026; JSON-LD and full-mappings files): https://d3fend.mitre.org/resources/ontology/
- [W11] W3C PROV-O (Recommendation): https://www.w3.org/TR/prov-o/
- *(Gremlin-era source, no longer used)* [W12] Microsoft Learn, Cosmos DB for Gremlin support and compatibility: https://learn.microsoft.com/en-us/azure/cosmos-db/gremlin/support
- [W13] SLSA provenance: https://slsa.dev/spec/v1.0/provenance
- [W14] OWASP Top 10 for LLM Applications 2025 (LLM06, LLM10): https://genai.owasp.org/llm-top-10/
- [W15] Model Context Protocol, security best practices: https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices
- [W16] OWASP API Security Top 10 2023, API4: https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/
- [W17] Microsoft Learn, Graph in Microsoft Fabric (GQL) and its limitations: https://learn.microsoft.com/en-us/fabric/graph/overview, https://learn.microsoft.com/en-us/fabric/graph/limitations
- *(Gremlin-era source, no longer used)* [W18] Microsoft Learn, data partitioning in Cosmos DB for Gremlin: https://learn.microsoft.com/en-us/azure/cosmos-db/gremlin/partitioning
- *(Gremlin-era source, no longer used)* [W19] Microsoft Learn, graph data modeling for Cosmos DB for Gremlin: https://learn.microsoft.com/en-us/azure/cosmos-db/gremlin/modeling

- [W20] NIST SP 800-53 Rev. 5 OSCAL catalog (version 5.2.0, OSCAL 1.2.3, modified Oct 22, 2026; read directly, including CM-4 and AC-6 statements) and baseline profiles: https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5/json
- [W21] MITRE ATT&CK Data Model, specification 3.3.0 (detection strategies, analytics, data components): https://mitre-attack.github.io/attack-data-model/schemas/3.3.0/ and https://github.com/mitre-attack/attack-stix-data/blob/HEAD/USAGE.md
- [W22] ServiceNow docs, CI identification rules (IRE): https://www.servicenow.com/docs/r/servicenow-platform/configuration-management-database-cmdb/t_CreateCIIdentificationRule.html
- [W23] ServiceNow docs, reconciliation rules and data refresh (staleness) rules: https://www.servicenow.com/docs/r/zurich/servicenow-platform/configuration-management-database-cmdb/create-reconciliation-rule.html and https://www.servicenow.com/docs/r/servicenow-platform/configuration-management-database-cmdb/create-datasource-staleness-rule.html
- [W24] ServiceNow docs, CMDB Health KPIs (correctness: orphan, stale with 60-day default, duplicate; completeness; compliance): https://www.servicenow.com/docs/r/servicenow-platform/configuration-management-database-cmdb/r_CMDBHealthMetrics.html
- [W25] Microsoft Learn, Defender EASM inventory asset states (Approved Inventory, Dependency, Monitor Only, Candidate, Requires Investigation): https://learn.microsoft.com/en-us/azure/external-attack-surface-management/understanding-inventory-assets
- [W26] Splink, the Fellegi–Sunter model (match weights from field comparisons): https://moj-analytical-services.github.io/splink/topic_guides/theory/fellegi_sunter.html
- [W27] LinkML (Linked data Modeling Language) and its generators: https://linkml.io/linkml/
- *(Gremlin-era source, no longer used)* [W28] Microsoft Learn, limits of Cosmos DB for Gremlin (repeat 32 loops, 30-second traversal timeout, operator depth 400): https://learn.microsoft.com/en-us/azure/cosmos-db/gremlin/limits
- *(Gremlin-era source, no longer used)* [W29] Microsoft Learn, Cosmos DB for Gremlin RBAC with Microsoft Entra ID and data-plane security reference; Azure CLI `az cosmosdb gremlin role definition`: https://learn.microsoft.com/en-us/azure/cosmos-db/gremlin/how-to-connect-role-based-access-control, https://learn.microsoft.com/en-us/azure/cosmos-db/gremlin/reference-data-plane-security, https://learn.microsoft.com/en-us/cli/azure/cosmosdb/gremlin/role/definition
- *(Gremlin-era source, no longer used)* [W30] Community note (not Microsoft): live tests of `repeat()` / `emit()` / `times()` / `simplePath()` on Cosmos Gremlin, May 2026: https://github.com/TjWheeler/deep-memory/blob/main/docs/cosmosdb-gremlin-compatibility.md
- [W31] Microsoft Learn, autoscale throughput (10%–100% range, hourly billing, dynamic scaling): https://learn.microsoft.com/en-us/azure/cosmos-db/provision-throughput-autoscale

- [W32] Microsoft GraphRAG, knowledge model (entities, relationships, text units linked by ID): https://microsoft.github.io/graphrag/index/default_dataflow/
- [W33] Martin Fowler, *Bitemporal History* (2021): https://martinfowler.com/articles/bitemporal-history.html
- [W34] OWASP Top 10 for Agentic Applications 2026 (Dec 9, 2025; ASI01–ASI10): https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/
- [W35] ServiceNow CSDM 5 is still the newest version (white paper May 8, 2025; no CSDM 6 yet): https://www.servicenow.com/community/common-service-data-model/csdm-5-finally-get-the-csdm-5-white-paper-here/ta-p/3254967
- [W37] CISA BOD 23-01, asset visibility (automated asset discovery every 7 days; vulnerability enumeration every 14 days): https://www.cisa.gov/news-events/directives/bod-23-01-improving-asset-visibility-and-vulnerability-detection-federal-networks

- [W38] OCSF `attack` object (ATT&CK tactic / technique tags on events): https://schema.ocsf.io/1.9.0/objects/attack
- [W39] MITRE CTID, Sensor Mappings to ATT&CK (built on ATT&CK v13.1): https://center-for-threat-informed-defense.github.io/sensor-mappings-to-attack/ and https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack
- [W40] SigmaHQ, pySigma OCSF pipeline (Sigma log-source category → OCSF class; pre-release): https://github.com/SigmaHQ/pySigma-pipeline-ocsf
- [W41] Microsoft Learn, immutable storage for Azure Blob (WORM): https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview
- [W42] OCSF schema 1.9.0 (newest release, Aug 3, 2026; class list read via the schema API): https://schema.ocsf.io/1.9.0/classes, https://github.com/ocsf/ocsf-schema/releases
- [W43] Azure Resource Graph change analysis (14-day retention; changes in under five minutes): https://learn.microsoft.com/en-us/azure/governance/resource-graph/changes/resource-graph-changes, https://learn.microsoft.com/en-us/azure/governance/resource-graph/changes/get-resource-changes
- [W44] Defender for Cloud: attack paths and security explorer (Defender CSPM), enabling Defender CSPM, continuous export: https://learn.microsoft.com/en-us/azure/defender-for-cloud/concept-attack-path, https://learn.microsoft.com/en-us/azure/defender-for-cloud/tutorial-enable-cspm-plan, https://learn.microsoft.com/en-us/azure/defender-for-cloud/continuous-export
- [W45] Microsoft Sentinel data tiers and retention (data lake up to 12 years); ASIM schemas: https://learn.microsoft.com/en-us/azure/sentinel/manage-data-overview, https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-schemas
- [W46] Microsoft Sentinel MCP server (GA Nov 18, 2025) and tool collections: https://techcommunity.microsoft.com/blog/microsoft-security-blog/microsoft-sentinel-mcp-server---generally-available-with-exciting-new-capabiliti/4470125, https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-mcp-tools-overview, https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-mcp-data-exploration-tool
- [W47] Microsoft Entra: data retention by license, log latency, activity logs via Graph (P1/P2): https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention, https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-log-latency, https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-analyze-activity-logs-with-microsoft-graph
- [W48] Microsoft Purview audit retention and search (60–90 min typical availability); Office 365 Management Activity API reference: https://learn.microsoft.com/en-us/purview/audit-log-retention-policies, https://learn.microsoft.com/en-us/purview/audit-search, https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference
- [W49] Microsoft MCP Server for Enterprise (preview; global only; read-only Entra scenarios; 100 calls/min/user): https://learn.microsoft.com/en-us/graph/mcp-server/overview, https://github.com/microsoft/EnterpriseMCP
- [W50] Defender XDR advanced hunting (30 days) and streaming API: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview, https://learn.microsoft.com/en-us/defender-xdr/streaming-api
- [W51] Azure MCP Server 2.0 stable release (Apr 10, 2026) and releases: https://devblogs.microsoft.com/azure-sdk/announcing-azure-mcp-server-2-0-stable-release/, https://github.com/microsoft/mcp/releases
- [W52] OCI Audit retention (365 days, fixed) and search latency (up to 15 min): https://docs.oracle.com/en-us/iaas/Content/Audit/Tasks/settingretentionperiod.htm, https://docs.oracle.com/en-us/iaas/Content/Audit/Tasks/searching-log-events.htm
- [W53] Oracle Cloud Guard FAQ and Connector Hub pricing / FAQ: https://www.oracle.com/security/cloud-security/cloud-guard/faq/, https://www.oracle.com/application-development/connector-hub/pricing/, https://www.oracle.com/application-development/connector-hub/faq/
- [W54] Oracle Fusion Cloud Applications, Audit Report REST endpoint (26c): https://docs.oracle.com/en/cloud/saas/applications-common/26c/farca/op-fscmrestapi-fndauditrestservice-audittrail-getaudithistory-post.html
- [W55] Cisco Foundation AI, Foundation-Sec-8B-Reasoning (Jan 28, 2026): https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Reasoning, https://blogs.cisco.com/security/foundation-sec-8b-reasoning-first-open-weight-security-reasoning-model
- [S1]–[S19] Store comparison sources: see `STORE-COMPARISON.md`

**Cosmos DB for NoSQL sources (read Oct 29, 2026:**
- [M1] Transactional batch (same logical partition, ACID, 100 operations / 2 MB / 5 s; Python `execute_item_batch`): https://learn.microsoft.com/en-us/azure/cosmos-db/transactional-batch
- [M2] Hierarchical partition keys (up to 3 levels, prefix routing, prefixes may exceed 20 GB, set only at creation, 50 GB physical split): https://learn.microsoft.com/en-us/azure/cosmos-db/hierarchical-partition-keys
- [M3] Partitioning overview (key can't be changed in place; 20 GB logical partition; choosing keys): https://learn.microsoft.com/en-us/azure/cosmos-db/partitioning
- [M4] Data modeling (avoid unbounded embedded arrays; reference instead): https://learn.microsoft.com/en-us/azure/cosmos-db/modeling-data
- [M5] Request units (1 KB point read ≈ 1 RU): https://learn.microsoft.com/en-us/azure/cosmos-db/request-units
- [M6] Optimizing read and write cost (query of 1,000 × 1 KB items ≈ 1,000 RU; 1 KB insert unindexed ≈ 5.5 RU; replace ≈ 2× insert): https://learn.microsoft.com/en-us/azure/cosmos-db/optimize-cost-reads-writes
- [M7] Indexing policies (included / excluded paths): https://learn.microsoft.com/en-us/azure/cosmos-db/index-policy
- [M8] Fabric mirroring for Cosmos DB, limitations (continuous backup, auth, VNet gateway, OneLake private endpoint / CMK, nested JSON, deletes / TTL): https://learn.microsoft.com/en-us/fabric/mirroring/azure-cosmos-db-limitations
- [M9] Change feed (latest-version vs all-versions-and-deletes modes) and change feed processor: https://learn.microsoft.com/en-us/azure/cosmos-db/change-feed, https://learn.microsoft.com/en-us/azure/cosmos-db/change-feed-processor
- [M10] Data-plane RBAC with Entra ID (built-in Data Reader / Contributor, data actions, container scopes, `disableLocalAuth`): https://learn.microsoft.com/en-us/azure/cosmos-db/how-to-connect-role-based-access-control, https://learn.microsoft.com/en-us/azure/cosmos-db/reference-data-plane-security
- [M11] `azure-cosmos` for Python 4.17.1 (Sep 16, 2026; Python 3.9–3.13) and changelog: https://pypi.org/project/azure-cosmos/, https://github.com/Azure/azure-sdk-for-python/blob/main/sdk/cosmos/azure-cosmos/CHANGELOG.md
- [M12] Serverless (single region; 5,000 RU/s per physical partition): https://learn.microsoft.com/en-us/azure/cosmos-db/serverless
- [M13] Continuous backup tiers (7 / 30 / 35 days; storage charged only for 30 / 35): https://learn.microsoft.com/en-us/azure/cosmos-db/continuous-backup-restore-introduction
