# How to build a tool card

A **tool card** is one entry in the tool registry (tier T2). It tells an agent three things:

1. **What the tool can answer** (`answers`).
2. **How to ask it** (`tool_name`, `mcp_server`, `call_template`).
3. **Where permission is decided**: a pointer to the MCP gateway (`gateway_tool_ref`). The card never
   holds credentials, access lists or approval rules.

A card also links to the public frameworks: which OCSF classes it emits, which ATT&CK or ATLAS
techniques it detects, and which D3FEND techniques it implements. Those links are what let the
graph walk from "technique T1078" to "ask this tool".

You write the card in a short YAML file. The builder fills in the fixed fields and checks the
result. This guide uses only synthetic names.

## Before you start

- Install the package (`uv pip install -e '.[dev]'`). This adds the `atlas-tool-card` command.
  Without installing, use `python tools/build_tool_card.py` with the same arguments.
- Optional but recommended: download the public framework files with `python tools/fetch_sources.py`.
  Then the validator can confirm that every technique and class id you link to really exists.
  Without them, it still checks everything else and prints a warning for each shelf it skipped.

## Step 1. Start from a template

```bash
atlas-tool-card init --out signin-logs.yaml --id tool:example:signin-logs --domain identity
```

## Step 2. Fill in the card

Here is a complete, annotated example. Everything under `card:` describes the tool. Everything
under `links:` connects it to the frameworks.

```yaml
card:
  id: tool:example:signin-logs       # Required. tool:<name>, lower case, no spaces.
  domain: identity                   # Required. Sets the partition key tools:<domain>.
                                     # Pick a domain such as identity, endpoint, network, cloud, email.
  tool_name: example.signins.list    # The tool name as the MCP server exposes it.
  name: Example sign-in logs         # Display name. Defaults to tool_name.
  status: candidate                  # candidate | active | deprecated | retired.
                                     # Only active cards are offered to agents.
  card_kind: data_source             # data_source | gateway | pipeline | action.
  summary: Sign-in events for user accounts in the example identity provider.
  answers:                           # Plain questions the tool can answer. Agents match on these.
    - who signed in, from where, when, and with which result
    - failed sign-ins for one account in a time window
  mcp_server: example-idp            # The MCP server that exposes the tool.
  call_template: '{"user": "<user id>", "since": "<ISO time>"}'   # JSON string. Never credentials.
  gateway_tool_ref: gateway:example.signins.list   # Pointer only. Leave null until registered.
  requires_approval_hint: false      # A hint. The MCP gateway decides approvals.
  owner_ref: team:example-identity   # Team pointer, not a person.

  # Public product facts only (DESIGN 1.3.1). Never record whether your organization is licensed.
  license_required: Included with the example identity plan
  retention_native: 30 days
  typical_latency: minutes
  normalization: native              # native | asim | ocsf
  ocsf_targets: [3002]               # OCSF class UIDs the data maps to.
  facts_checked_at: "2026-12-20"
  facts_source: https://example.com/docs/signin-retention

  valid_from: "2026-12-20"           # Defaults to today. valid_to defaults to open-ended.

links:
  - label: emits                     # The tool produces this OCSF class.
    target: ocsf@1.9.0:class:3002
  - label: tool_detects              # The tool can detect this ATT&CK technique.
    target: attack-ent@v20.0:T1078
    how: sign-in events with unusual location or result
  - label: tool_detects
    target: attack-ent@v20.0:T1110
    how: many failed sign-ins in a short time
```

Several cards can share one file: use a top-level `cards:` list, where each entry has its own
`card:` and `links:`.

### Link labels

| Label | Points to | Target id looks like |
|---|---|---|
| `emits` | OCSF class or CoSAI RFC field | `ocsf@1.9.0:class:3002` |
| `tool_detects` (or `detects`) | ATT&CK or ATLAS technique | `attack-ent@v20.0:T1078`, `atlas@v2026.10:AML.T0051` |
| `tool_implements` (or `implements`) | D3FEND technique | `d3fend@1.6.0:D3-NTA` |
| `covers` | Anything the tool reports on | depends on the target |

Optional keys on a link: `how`, `query_ref`, `target_label` (only if the builder cannot infer it),
`target_pk` (defaults to the shelf part of the target id).

### Rules that are easy to miss

- **No secrets.** No passwords, tokens, API keys, connection strings or account keys anywhere in the
  card, including inside `call_template`. Use placeholders such as `<user id>`. The validator
  rejects values that look like credentials.
- **Pointers, not permissions.** `gateway_tool_ref` names the gateway entry. Who may call the tool
  stays in the gateway.
- **Public facts only in this repository.** Real tool inventories are written only inside the
  organization that deploys the graph.
- **Use full framework ids** with the shelf and version, for example `attack-ent@v20.0:T1078`. The
  pinned shelves are listed in `sources/sources.lock.yaml`.

## Step 3. Validate

```bash
atlas-tool-card validate signin-logs.yaml
```

The validator checks:

- the compiled documents against `generated/atlas-schema.json` (closed JSON Schema);
- the schema rules in `src/atlas_kg/schema_rules.py`, including partition keys, allowed edge
  targets and the no-secrets check;
- that every linked shelf is a pinned shelf, and, when the framework files are downloaded, that
  each target id exists on that shelf.

Shelf checking options:

| Option | Behavior |
|---|---|
| `--shelves auto` (default) | Check shelves whose files are downloaded; warn and skip the others. |
| `--shelves require` | Fail if a linked shelf's files are not downloaded. Use in CI after fetching. |
| `--shelves skip` | Do not check shelves. |
| `--strict` | Treat warnings as failures. |

When a shelf is checked, the validator prints a note with the shelf, the number of links checked,
the pinned file hashes from `sources/fetched.lock.json`, and the date of the check (`validated as of`).
If a downloaded file no longer matches its recorded hash (pin drift), the shelf is not used: the
validator warns in `auto` mode and fails in `require` mode, and says it is pin drift.


**Live shelf validation, as of 2026-12-20.** With the public framework files downloaded, the
synthetic tool cards (`examples/synthetic/tools-example.json`), the starter card and the example in
this guide were checked against the pinned shelves with `--shelves require`:

| Shelf | Links checked | Result |
|---|---|---|
| `attack-ent@v20.0` | 5 | all found |
| `d3fend@1.6.0` | 2 | all found |
| `ocsf@1.9.0` | 4 | all found |

All three files passed with 0 errors and 0 warnings, and each checked shelf was reported as
`validated as of 2026-12-20`.

The ATT&CK v20.0 bundles (Enterprise, ICS, Mobile) and the OCSF 1.9.0 files served on 2026-12-20
differ from the hashes recorded on 2026-10-29. The publisher moved the ATT&CK `v20.0` tag on
2026-11-05; the only difference in the newer ATT&CK bundles is one `created` timestamp per bundle,
and technique ids are the same. After review, the hashes recorded in
`sources/fetched.lock.json` were refreshed to the 2026-12-20 downloads (OI-23).

Exit code 0 means valid; 1 means errors.

## Step 4. Compile to JSON

```bash
atlas-tool-card compile signin-logs.yaml --out signin-logs.json
```

The output has the same shape as `examples/synthetic/tools-example.json`: a `documents` list with
the card vertex followed by its edges. The builder adds `pk`, `doc_type`, `label`, `tier`,
`schema_version`, `key`, `name`, confidence fields, valid time, and deterministic edge ids.
Compile refuses to write a file that fails validation (override with `--no-validate`).

`validate` also accepts compiled JSON, so you can re-check a file before loading it.

## Step 5. Load

Loading tool cards happens inside the deploying organization, through the tool-card sync template
(`src/atlas_kg/templates/tool_cards.py`, function `sync_cards`). Derived mirror edges are written
by the mirror job, not by the card author.
