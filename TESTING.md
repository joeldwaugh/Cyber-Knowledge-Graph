# Testing

If we claim a test result, we need to be able to back it up.

A published pass, fail, or skip count is only valid when it cites the GitHub Actions run that produced it. Local runs are useful while you work. They are not a substitute for that CI record.

## What CI runs

The CI workflow is [`.github/workflows/ci.yml`](.github/workflows/ci.yml). It runs on every pull request, on every push to `main`, and when someone starts it by hand (`workflow_dispatch`).

The security-scan workflow is [`.github/workflows/security-scan.yml`](.github/workflows/security-scan.yml). It runs on every pull request, on every push to `main`, on a weekly schedule, and on `workflow_dispatch`. Finding counts from that workflow are valid only when they cite the security-scan run URL. See [docs/security-scanning.md](docs/security-scanning.md).

The Scorecard workflow is [`.github/workflows/scorecard.yml`](.github/workflows/scorecard.yml). Scorecard counts and the issue-sync unit-test counts are valid only when they cite the matching run URL.

| Job | What it checks |
|---|---|
| `schema-and-lint` | Generated files still match `schema/atlas-schema.yaml`, and `linkml-lint --ignore-warnings` reports no errors |
| `unit-tests` | Pytest except the `sources` and `cosmos` markers. This includes schema tests, in-memory graph tests, admin MCP signed-audit-reference tests, tool-card tests, and Terraform `fmt` / `validate` |
| `sources-tests` | Pytest marked `sources`: loaders against the pinned public framework files |
| `cosmos-emulator` | Pytest marked `cosmos`: shelf lock, staging and promotion against the Azure Cosmos DB Linux emulator container |
| `package` | Builds the `thread-chart` wheel and sdist, installs the wheel in a clean virtualenv, and runs old and new imports plus every CLI |
| `zizmor` | Offline lint of `.github/workflows` and `.github/actions` with zizmor 1.34.0. Online audits are off |
| `CI summary` | Combined counts for the commit, with the commit SHA |

Each test job writes JUnit XML, uploads it as an artifact for 90 days, and writes a job summary with the pass, fail and skip counts and the commit SHA. The zizmor job uploads JSON, SARIF, and `counts.json` for 90 days and writes the finding counts in its job summary. The `CI summary` job writes the combined `ci-summary` artifact.

The zizmor job and the CI summary job call the shared composite actions in [thread-architecture](https://github.com/joeldwaugh/thread-architecture), pinned to a full commit SHA. The job names stay `zizmor` and `CI summary`.

CI downloads the pinned public framework files and checks their SHA-256 values against `sources/fetched.lock.json`. If a publisher has changed a pinned file, the sources jobs fail instead of skipping.

The Cosmos job uses the Linux emulator image as a GitHub Actions service. That emulator does not enforce authentication or Entra RBAC. CI does not talk to a real Azure Cosmos DB account, and it does not run `terraform plan` or `terraform apply`.

## How to verify a claimed result

1. Open the cited CI run URL. It looks like `https://github.com/joeldwaugh/thread-chart/actions/runs/<run-id>`.
2. Confirm the run is for the commit you care about. The commit SHA is on the run page and in each job summary.
3. Open each job and read its summary. The summary lists tests, passed, failed and skipped for that suite, plus the commit SHA.
4. Download the artifacts from the run:
   - `junit-schema-and-lint`
   - `junit-unit-tests`
   - `junit-sources-tests`
   - `junit-cosmos-emulator`
   - `package-results`
   - `zizmor-results`
   - `ci-summary`
5. Compare the counts in the claim with the job summary and the JUnit file. If the run URL is missing, or the counts do not match, the claim is not backed up.

A green badge only means the latest run on that branch succeeded. For a specific claim, use the run URL, not the badge.

## Rule for published counts

Published test counts must cite a CI run URL.

That includes counts in the README, changelog, pull requests, release notes, and any other public write-up. Quote the suite name, the pass / fail / skip counts, the commit SHA, and the run URL.

## Local checks

These commands are for development. To publish their counts, re-run them in CI and cite that run.

```bash
uv venv --python 3.13 && source .venv/bin/activate
uv pip install -e '.[dev]'
python tools/gen_artifacts.py --check
linkml-lint --ignore-warnings schema/atlas-schema.yaml
pytest -m "not sources and not cosmos"
python tools/fetch_sources.py --check
pytest -m sources
```

Terraform tests run when `terraform` is on `PATH`. Cosmos emulator tests need `ATLAS_TEST_COSMOS_ENDPOINT` (see [RUNBOOK.md](RUNBOOK.md) section 7).

## Shelf manifest hashes

Shelf manifests are hashed from RFC 8785 canonical JSON (`rfc8785` 0.1.4). Changing that canonicalization changes existing manifest hashes.

This repository holds no promoted shelves. It has not been deployed, and no Cosmos data is committed. There is nothing here to rehash.

If a deploying organization already promoted shelves under an earlier hasher (`json.dumps` with sorted keys, or the later integral-float normalizer), do this once before relying on promotion checks:

1. Read every vertex and edge on the locked shelf.
2. Recompute `manifest_sha256` with the current code.
3. Write the new hash onto `_shelf.manifest_sha256` and onto the matching ChangeSet and Approval records, in a reviewed admin change.
4. Record the old hash, the new hash, and the shelf id.

Do not mix hashes from two canonicalizers in one promotion check.
