# Runbook

For the team that deploys and runs the graph. Everything here runs **inside your organization's cloud environment**, except sections 2
and 7a, which use public data only and can run on any workstation.

Roles: **build owner / approver** = the accountable person (later also a named delegate). **Build lead** = whoever runs the infrastructure code and stages changes.
The build lead stages; the approver promotes. The code refuses a promotion where the approver
staged or requested the change.

Identities: every workload uses its own managed identity through `DefaultAzureCredential`. There
are no account keys: local auth is disabled on the account. Each identity gets only the role it
needs:

| Role | Can do |
|---|---|
| `graph_reader` | read frameworks and tools |
| `estate_reader` | read estate (restricted) |
| `framework_loader` | write frameworks, no delete |
| `promoter` | write frameworks, no delete |
| `tool_sync` | write tools, no delete |
| `estate_sync` | write estate, no delete (restricted) |
| `mirror_job` | read the change feed; write mirrors to estate, tools and leases (restricted) |
| `export_job` | read all containers (restricted) |

Environment variables used by the tools:

| Variable | Meaning |
|---|---|
| `ATLAS_COSMOS_ENDPOINT` | account endpoint (Terraform output `cosmos_endpoint`) |
| `ATLAS_COSMOS_DATABASE` | defaults to `atlas` |
| `ATLAS_ENABLE_ESTATE=true` | only for deployments allowed to read estate |
| `ATLAS_AUDIT_LOG` | file for the MCP server's audit lines (default stderr) |
| `ATLAS_HOME` | package root, if not the working directory |
| `ATLAS_GATEWAY_AUDIT_KEYS_FILE` | YAML, JSON or PEM file of gateway Ed25519 public keys |
| `ATLAS_GATEWAY_PUBLIC_KEY_PATH` | one gateway Ed25519 public key PEM file |
| `ATLAS_GATEWAY_ISSUER` | if set, signed audit references must name this issuer |

---

## 1. Deploy (Terraform)

Prerequisites:
- Terraform >= 1.9 (tested with 1.17.1) and azurerm `~> 5.12`.
- An existing Log Analytics workspace.
- A subnet for the private endpoint and the `privatelink.documents.azure.com` DNS zone. Recommended; the account has public access off by default.

```bash
cd infra/terraform
cp backend.tf.example backend.tf                 # set your state storage (Entra auth)
cp terraform.tfvars.example terraform.tfvars     # region, names, workspace, subnet, principals
terraform init
terraform providers lock -platform=windows_amd64 -platform=darwin_arm64 -platform=linux_amd64
terraform fmt -check && terraform validate
terraform plan -out atlas.tfplan                 # review: no keys, local auth off, roles as expected
terraform apply atlas.tfplan
```

Check after apply:
- `local_authentication_enabled = false`;
- the containers `frameworks`, `tools` and `estate` are on `/pk`, and `leases` is on `/id`;
- the index policies match `infra/terraform/generated/`;
- the diagnostic setting sends logs to the workspace (resource-specific tables);
- each managed identity holds only its role (see the table above);
- `lock_snapshot_policy` stays `false` until the build owner agrees retention, because locking is irreversible.

Index policies come from the schema. After any schema change, run `python tools/gen_artifacts.py`,
then `terraform plan`. An index change rebuilds the index in the background, without downtime, but
it costs RU.

## 2. Build and verify framework shelves (public data; any workstation)

```bash
python tools/fetch_sources.py                    # official URLs in sources/sources.lock.yaml
atlas-load list
atlas-load build all --out out                   # validates every document against the schema
atlas-load verify --out out                      # cross-shelf references; expect 0 dangling
```

`fetch_sources.py` records a SHA-256 for each file in `sources/fetched.lock.json`. If a publisher
re-issues a file, the loaders stop with `PinDrift`. To accept the new file:
1. Review the change.
2. Update the pin.
3. Commit the change to the lock file.

**New framework version:**
1. Add the new shelf to `sources/sources.lock.yaml`. Use the publisher's official URL, and add `released` and a note.
2. Fetch, build and verify.
3. Note the version in `CHANGELOG.md` and re-check `OPEN-ITEMS.md` (OI-22).

## 3. First-time registry seed (once per account)

Run as the build lead identity, with the `framework_loader` role:

```bash
atlas-load seed-policy --approver <approver-upn>     # add the delegate when named
```

This writes the `graph-approver` role and one approval policy per change class. If they are
missing, promotion fails closed.

## 4. Stage a framework version (build lead)

```bash
export ATLAS_COSMOS_ENDPOINT=https://<account>.documents.azure.com:443/
atlas-load stage attack-ent@v20.0 --staged-by <build-lead-upn> --requested-by <requester-upn>
atlas-load status attack-ent
```

Staging writes the shelf with idempotent upserts. Each batch first checks that the shelf manifest
says `locked = false`; a locked shelf cannot be changed. Staging then records a `ChangeSet`
(diff +added / ~changed / -retired, and the manifest SHA-256). The hash is SHA-256 over RFC 8785
canonical JSON of each publisher vertex and edge. **Nothing is visible to readers until promotion.**

Changing the canonicalizer changes existing manifest hashes. This repository contains no promoted
shelves. If a deployment already promoted shelves under an earlier hasher, recompute each locked
shelf's hash with the current code and rewrite `_shelf`, ChangeSet and Approval records in one
reviewed admin change. See [TESTING.md](TESTING.md).

Re-running a stage is safe: ids are deterministic. Stage the base frameworks before the crosswalks
that refer to them (for example `d3fend@1.6.0` before `xw:d3fend-attack@1.6.0`).

## 5. Promote a framework version (needs the build owner's approval)

Promotion is **not** in the CLI. It runs only through the admin MCP server (`atlas-admin-mcp`),
behind an MCP gateway that enforces an approval step:

1. The build lead calls `list_staged` and opens a gateway approval card. The card carries the change set id, the diff summary and the manifest hash.
2. **The build owner (or the named delegate) approves the card in the gateway.** Nobody else can.
3. The gateway calls `promote(change_set_id, approver_identity, gateway_audit_ref, workflow_id)`, passing the signed audit reference it issued and the THREAD Run ID (`gen_ai.run.id` / `thread.run_id`). Before acting, the server checks:
   - `gateway_audit_ref` is a signed object, not a bare string;
   - the Ed25519 signature verifies with a public key loaded from config (never from the caller);
   - the reference has not expired;
   - `gen_ai.run.id` matches `workflow_id`;
   - `approver` matches `approver_identity`;
   - `arguments_sha256` matches the RFC 8785 hash of the write arguments;
   - `decision` is `allow`;
   - the approver holds `graph-approver`;
   - the approver is not the person who staged or requested the change;
   - the policy exists;
   - the manifest hash still matches.
   Any failed check refuses the write and records the reason on the audit log. Configure the public keys before the first promotion; see [docs/GATEWAY-AUDIT-REF.md](docs/GATEWAY-AUDIT-REF.md).
4. Promotion step 1 locks the shelf.
5. Step 2 is one transactional batch on the registry partition. If the pointer's ETag has changed in the meantime, the whole batch fails and nothing changes. The batch:
   - moves the pointer (`current` becomes the new version, `previous` the old one), with an ETag check;
   - archives the old version, or marks it `pinned` if it is a kept shelf;
   - records the Approval;
   - marks the ChangeSet `promoted`.
6. Check the result with `atlas-load status <framework>` and the `framework_status` MCP tool.

## 6. Roll back

The same path as promotion. The `rollback(framework, requested_by, approver_identity,
gateway_audit_ref, workflow_id)` tool, behind a gateway card approved by the build owner, verifies the signed
reference, then swaps `current` and `previous` back in one batch and records a new Approval.
Shelves are never deleted, so a rollback is instant and loses nothing.

To roll back further than one step:
1. Re-stage the older shelf.
2. Promote it through the normal approval.

Infrastructure rollback has two parts:
- **Code and config:** revert the commit, then `terraform plan` and `apply`.
- **Data:** continuous backup gives point-in-time restore into a **new** account. Point the endpoint variables at it after checks.

## 7. Tests

GitHub Actions runs the schema checks, unit tests, sources tests and Cosmos emulator tests. How to verify a claimed result is in [TESTING.md](TESTING.md). Published test counts must cite a CI run URL.

### 7a. In-memory (any workstation)

```bash
pytest -m "not sources and not cosmos"     # fast
pytest -m sources                          # after tools/fetch_sources.py
python tools/gen_artifacts.py --check
```

### 7b. Against the Cosmos DB emulator

The emulator has **no Entra RBAC**, so it uses its published well-known key. That key is public and
is used **only** for the local emulator. Never put a real account key in an environment variable or
a file; real accounts have key auth disabled anyway.

```bash
docker run -d --name cosmos-emulator -p 8081:8081 -p 10250-10255:10250-10255 \
  mcr.microsoft.com/cosmosdb/linux/azure-cosmos-emulator:latest
export ATLAS_TEST_COSMOS_ENDPOINT=https://localhost:8081/
export ATLAS_TEST_COSMOS_KEY='<emulator well-known key from Microsoft docs>'
export ATLAS_TEST_VERIFY=0                 # emulator self-signed certificate; or import its cert
pytest -m cosmos
```

The test makes a throwaway database and drops it afterwards. It covers seeding, staging, the
transactional promotion and the shelf lock. Before relying on the emulator, check Microsoft's
emulator docs for features it does not support (https://learn.microsoft.com/en-us/azure/cosmos-db/emulator
and https://learn.microsoft.com/en-us/azure/cosmos-db/emulator-linux).

### 7c. Against a test account (recommended before production; P2-T2)

Use a separate, non-production account deployed from the same Terraform. Do **not** set
`ATLAS_TEST_COSMOS_KEY`; the test then uses `DefaultAzureCredential`, which also exercises the
RBAC roles (OI-05).

```bash
export ATLAS_TEST_COSMOS_ENDPOINT=https://<test-account>.documents.azure.com:443/
pytest -m cosmos
ATLAS_COSMOS_ENDPOINT=$ATLAS_TEST_COSMOS_ENDPOINT atlas-load mirror      # OI-04
```

## 8. Estate and tool data (inside your organization only)

- `src/atlas_kg/templates/` holds **templates** (estate sync, tool cards, coverage job), together with synthetic examples. Build the real source adapters (CMDB, Azure Resource Graph, Entra, scanners and so on) inside your organization, against the `SourceAdapter` interface.
- Run them with the `estate_sync` or `tool_sync` identity.
- The example adapter refuses any file without the SYNTHETIC notice. Real adapters must read from the source systems directly, never from files copied off-site.
- The coverage job writes `telemetry_coverage` edges. A signal that has not been evaluated is `unknown`, never blank. For the license rules, see `docs/TELEMETRY-LICENSING.md`; `license_unconfirmed` stays until your licensing team confirms what is held.

## 9. Mirror job (inside your organization)

```bash
ATLAS_ENABLE_ESTATE=true atlas-load mirror            # one pass; schedule every few minutes
atlas-load mirror --rebuild                           # weekly or on demand: regenerate all mirrors
```

The job reads the change feed of `estate` and `tools` and writes the derived mirror edges and the
copied target fields. It saves the continuation token in `leases` only after a page is applied.
Because it is idempotent, re-running after a failure is safe. Run it with the `mirror_job`
identity.

## 10. MCP servers

- `atlas-graph-mcp --transport streamable-http` is read-only:
  - framework tools always;
  - estate tools only when `ATLAS_ENABLE_ESTATE=true` and the identity holds `estate_reader`.
  - Every query is capped: at most 6 hops, a fan-out cap, an RU budget and 200 rows per result.
  - Every call writes one audit JSON line with the snapshot id.
- `atlas-admin-mcp` offers promote and rollback only. Run it with the `promoter` identity, reachable only from the MCP gateway.
- Neither server authenticates callers itself. Host them behind the MCP gateway (or an equivalent) with Entra auth (OI-19).

## 11. Export and snapshots

```bash
atlas-load export --out snap-$(date +%F) --containers frameworks tools        # add estate inside your organization
az storage blob upload-batch --auth-mode login --account-name <snapshot account> \
  -d snapshots/$(date +%F) -s snap-$(date +%F)
```

The export is plain vertex and edge JSONL, with a manifest that records counts and the SHA-256 of
each file. It can be loaded into any graph or document store, and back into Cosmos. Snapshots land
in the WORM container (time-based retention, default 365 days; OI-12).

## 12. Monitoring

The diagnostic setting sends these resource-specific tables to Log Analytics:
- `CDBDataPlaneRequests`
- `CDBQueryRuntimeStatistics`
- `CDBPartitionKeyStatistics`
- `CDBPartitionKeyRUConsumption`
- `CDBControlPlaneRequests`

It also sends the `Requests` metric. Suggested alerts:
- throttled requests (HTTP 429) above 1% for 15 minutes;
- any control-plane write outside a change window;
- data-plane requests from an unexpected principal;
- the mirror job not advancing its token for more than 1 hour.


## 13. Query caps and tuning defaults

All caps and tuning numbers are **configurable defaults** defined in `src/atlas_kg/config.py`.
You do not need to edit code to change them.

### Where settings come from

> **Restart required.** Each process reads its configuration once, the first time it is needed, and
> keeps it. After changing `config/atlas.yaml`, the file named by `ATLAS_CONFIG`, or any `ATLAS_*`
> environment variable, restart the MCP server (or any other running Chartthread process). Code can call
> `atlas_kg.config.reload_config()` instead, but a deployed server should be restarted.

Later sources override earlier ones:

1. built-in defaults;
2. a config file: the path in `ATLAS_CONFIG`, otherwise `config/atlas.yaml` in the working directory
   if it exists (`config/atlas.example.yaml` is a copy of the built-in values to start from);
3. environment variables;
4. runtime values: `Limits(...)` in code, the `max_hops`, `max_visits` and `ru_budget` arguments of
   the `blast_radius` MCP tool, or `atlas_kg.config.configure({...})` in a process.

Unknown setting names, wrong types and a missing `ATLAS_CONFIG` file are errors, so a typo does not
silently fall back to a default.

Show what is in effect:

```bash
python -m atlas_kg.config
python -m atlas_kg.config --config config/atlas.example.yaml --mode eval
```

### Defaults, production ceilings and eval mode

| Kind | Meaning |
|---|---|
| `defaults` | Used when a caller does not ask for a value |
| `ceilings` | Production hard ceilings: the most a caller may ask for. Enforced in `mode: production` (the default) |
| `eval_ceilings` | Used only in `mode: eval`. Much higher than production, kept as a safety stop |

| Setting | Default | Production ceiling | Eval ceiling |
|---|---|---|---|
| `max_hops` | 4 | 6 | 12 |
| `max_visits` | 300 | 5000 | 100000 |
| `max_fanout` | 200 | 5000 | 100000 |
| `ru_budget` | 3000 | 20000 | 200000 |
| `time_limit_s` | 10 | 30 | 300 |
| `max_rows` (rows per result list from the MCP server) | 200 | 1000 | 10000 |

Some templates start from their own values (for example exposure uses `max_hops` 2); see
`templates` in the example file. The confidence weights, the pointer cache time and the store
batch sizes are in the same file.

**Operators (production):** keep `mode: production`. Change defaults or ceilings in
`config/atlas.yaml` or with environment variables, then restart the MCP server. Example: allow up
to 5 hops by default and never more than 6:

```yaml
defaults: {max_hops: 5}
ceilings: {max_hops: 6}
```

or `ATLAS_MAX_HOPS=5`.

**Evaluators (proofing sweeps):** set `ATLAS_MODE=eval` and vary one setting at a time, for example
`max_hops` = 2, 4, 6, 8, 10, like a temperature sweep. Eval mode may go beyond the production
ceilings. For a sweep inside one process, change the process configuration before each call:

```python
from atlas_kg import config, traverse as T

for hops in (2, 4, 6, 8, 10):
    config.configure({"mode": "eval", "defaults": {"max_hops": hops}}, reset=True)
    result = T.blast_radius(estate, asset_id)
```

Or pass `limits=T.Limits(max_hops=hops)` to one call while the process is in eval mode. Call
`config.configure(reset=True)` afterwards. Never run the production MCP server in eval mode.

### Environment variables

| Variable | Setting |
|---|---|
| `ATLAS_CONFIG` | Path of the config file |
| `ATLAS_MODE` | `production` or `eval` |
| `ATLAS_MAX_HOPS`, `ATLAS_MAX_VISITS`, `ATLAS_MAX_FANOUT`, `ATLAS_RU_BUDGET`, `ATLAS_TIME_LIMIT_S`, `ATLAS_MAX_ROWS` | `defaults.<setting>` |
| `ATLAS_CEILING_<SETTING>` | `ceilings.<setting>` (same setting names) |
| `ATLAS_EVAL_CEILING_<SETTING>` | `eval_ceilings.<setting>` |
| `ATLAS_TEMPLATE_<TEMPLATE>_<SETTING>` | `templates.<template>.<setting>`, e.g. `ATLAS_TEMPLATE_EXPOSURE_MAX_HOPS` |
| `ATLAS_FRAMEWORK_RU_<TEMPLATE>` | `framework_ru_budget.<template>`, e.g. `ATLAS_FRAMEWORK_RU_MUST_GAPS` |
| `ATLAS_POINTER_TTL_S` | `defaults.pointer_ttl_s` |
| `ATLAS_FRONTIER_CHUNK`, `ATLAS_READ_CHUNK` | `store.frontier_chunk`, `store.read_chunk` |
| `ATLAS_MATCH_FACTOR_<RULE>`, `ATLAS_CONFLICT_PENALTY`, `ATLAS_OWNER_CONFIRM_DAYS` | confidence weights (`RULE`: `STRONG_KEY`, `MANUAL`, `COMPOSITE`, `WEAK`) |
| `ATLAS_BAND_HIGH`, `ATLAS_BAND_MEDIUM`, `ATLAS_BAND_LOW` | confidence band thresholds |
| `ATLAS_GATEWAY_AUDIT_KEYS_FILE` | `gateway.audit_keys_file` |
| `ATLAS_GATEWAY_PUBLIC_KEY_PATH` | `gateway.public_key_path` |
| `ATLAS_GATEWAY_ISSUER` | `gateway.issuer` |

Fixed service limits, such as 100 operations per Cosmos transactional batch, are not tuning and
stay in code.
