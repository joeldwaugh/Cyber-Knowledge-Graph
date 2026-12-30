# Security scanning

This repository scans every pull request and every push to `main`. A weekly
schedule repeats the same ingest scans and adds a full-history secret scan.
OpenSSF Scorecard runs on pull requests, pushes to `main`, the weekly
schedule, and `workflow_dispatch`.

The aggregating check is **security-scan summary**. The existing CI workflow
still runs schema checks, tests, and the offline zizmor lint.

Published finding counts are valid only when they cite a GitHub Actions run
URL for that commit. See [TESTING.md](../TESTING.md).

## What blocks and what is advisory

The gate fails only on:

- a **new** high or critical finding that is not in [`security/baseline.json`](../security/baseline.json)
- any secret finding that is not a documented fixture exclusion or a triaged baseline entry

Everything else is advisory and is uploaded to GitHub code scanning as SARIF
when the tool can emit SARIF. Each tool also stores its raw report as a
90-day workflow artifact.

A baseline entry is allowed only after triage, and each entry has a one-line
justification. Rules are never disabled globally.

GitHub code scanning ignores SARIF `suppressions`, so a baselined Trivy
result left in the uploaded SARIF can still fail the GitHub Advanced
Security check. The Trivy job therefore uploads a filtered SARIF copy with
baseline matches removed. The unfiltered SARIF stays in the `trivy-results`
artifact. The same baseline file remains the source of truth for both gates.
This is the same fix as Control Plane PR #15.

## Path exclusions

These paths are excluded because they are generated dumps, not handwritten
source, or because they are a local download cache.

| Path | Why it is excluded |
|---|---|
| `generated/atlas-schema.json` | Generated JSON Schema (~1.1 MiB) produced from `schema/atlas-schema.yaml`. Scanning this copy as source makes Semgrep, Trivy, and secret scanners spend their timeout budget on generated data. |
| `src/atlas_kg/schema_data/atlas-schema.json` | The same generated JSON Schema, packaged with the Python module. Duplicate of the file above. |
| `generated/atlas_models.py` | Generated Pydantic models from the same schema. CodeQL ignores it so analysis stays on handwritten Python. |
| `.cache/` | Local fetch cache for public framework files. Those files are never committed. |

The LinkML source of truth in `schema/atlas-schema.yaml` stays in scope.
Benign fixtures stay in scope.

## Tools

| Tool | License | What it catches | Blocks | Advisory |
|---|---|---|---|---|
| [CodeQL](https://github.com/github/codeql-action) `security-extended` | MIT (action); CodeQL CLI terms apply | Python and GitHub Actions bugs: injection, path issues, workflow injection | New high/critical | Medium and low |
| [Semgrep CE](https://github.com/semgrep/semgrep) with `p/python`, `p/secrets`, `p/owasp-top-ten`, `p/terraform`, `p/github-actions` | LGPL-2.1 | Python, secrets, OWASP Top 10, Terraform, and Actions patterns | New high/critical and secret-rule hits | Warnings and info |
| [Bandit](https://github.com/PyCQA/bandit) | Apache-2.0 | Python AST issues such as shell use and unverified TLS | New high | Medium and low, including test `assert` noise |
| [OSV-Scanner](https://github.com/google/osv-scanner) via `google/osv-scanner-action` | Apache-2.0 | Known vulns in the resolved Python extras | New high/critical | Medium and low |
| [pip-audit](https://github.com/pypa/pip-audit) | Apache-2.0 | PyPI advisories in the same resolved extras | New high/critical | Medium and low |
| [dependency-review-action](https://github.com/actions/dependency-review-action) | MIT | New vulnerable dependencies introduced by a pull request | High or critical (`fail-on-severity: high`) | Lower severities |
| [gitleaks](https://github.com/gitleaks/gitleaks) | MIT | Secrets in the PR diff or current tree; weekly full history | Any remaining secret hit | None |
| [Trivy](https://github.com/aquasecurity/trivy) via `aquasecurity/trivy-action` | Apache-2.0 | Filesystem vulns/secrets and Terraform/HCL misconfig | New high/critical and secrets | Medium and low |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard-action) | Apache-2.0 | Supply-chain posture: pinning, token permissions, SAST, Dependabot | Never; SARIF only | All Scorecard findings |
| [zizmor](https://github.com/zizmorcore/zizmor) | MIT | Offline GitHub Actions lint in the existing CI workflow | Any zizmor finding | None |
| [Dependabot](https://docs.github.com/en/code-security/dependabot) | GitHub service | Weekly version updates for pip, GitHub Actions, and Terraform | Not a CI gate | Update PRs |

Python dependencies are version ranges in `pyproject.toml`. There is no
hashed lockfile. CI resolves the extras into a temporary freeze file for
OSV-Scanner and pip-audit. That freeze is an artifact, not a committed
lockfile.

GitHub dependency review needs the repository dependency graph. If that
setting is off, the workflow records the API failure and falls back to a
base-versus-head pip-audit of the resolved extras.

This repository has no Dockerfiles, so hadolint is not part of the scan.
Terraform/HCL is covered by Trivy config and Semgrep `p/terraform`.

## GitHub Issues for high and critical findings

The `findings-to-issues` job reads the security-scan artifacts and, when
the API allows it, open code-scanning alerts. It currently ships in
**dry-run mode only**. Every event, including pushes to `main`, logs the
HIGH and CRITICAL fingerprints it would open and creates no Issues.

That default is intentional. In the Control Plane the same job opened 35
Issues for about 14 root causes: one Issue per tool, line, and advisory
alias, using GitHub's alert severity instead of this repository's gate
severity. A grouping fix is still pending. Until that lands, Issue
creation stays off.

To enable create/update/close/reopen later, set the repository variable
`SECURITY_ISSUES_ENABLED` to `true`. With that variable set, pull requests
still dry-run, and pushes to `main`, the weekly schedule, and
`workflow_dispatch` sync Issues:

- One issue per HIGH or CRITICAL finding, including baseline items.
- Labels: `security`, `severity:high` or `severity:critical`, and `tool:<name>`.
- Deduped by `security-finding-fingerprint:` in the issue body.
- If the finding disappears from a main-branch scan, the job comments and closes the issue.
- If the finding returns, the job reopens the issue.
- Medium and low findings stay in Code Scanning only.

### Dismissing a false positive

To dismiss a finding:

1. Add the `false-positive` label to the issue.
2. Close the issue with a comment that states the reason.

The sync job will not reopen an issue that is closed and labeled
`false-positive`. Do not disable the scanner rule.

## Language coverage guard

The `language-coverage` job detects languages and package manifests from
file extensions, well-known manifest names, and the GitHub linguist
`repos/languages` API. It compares that set to
[`security/language-coverage.yml`](../security/language-coverage.yml).

If a new language or manifest appears without an entry, the job fails and
says which scanners to add. It also opens or updates one
`security-coverage` issue.

Today the map covers Python, Terraform/HCL, GitHub Actions, Shell, and YAML.
Shell is recorded because linguist reports the helper scripts; those
scripts have no dedicated SAST. A fixture under
`security/fixtures/language-coverage/uncovered-rust/` proves that adding a
`Cargo.toml` and `.rs` file trips the guard. That fixture is ignored by the
live repository scan.

## How to triage

1. Open the **security-scan summary** job for the commit and download the
   90-day artifacts.
2. Read the tool job summary. It lists severity, rule id, path, and line.
3. If the finding is a true positive in production code, fix it.
4. If it is a false positive or an accepted constraint, add one baseline
   row with a one-line justification. Do not disable the rule.
5. If it is an unfixed dependency advisory, record whether a fixed version
   exists and whether this repository's code path uses the vulnerable API.
6. Re-run the workflow and cite the new run URL.

## Repo-specific notes for copying this pattern

- Languages in this repo are Python, Terraform/HCL, GitHub Actions, and
  Shell. CodeQL covers Python and Actions only. Trivy config covers
  Terraform.
- There is no `requirements.txt` or lockfile. Dependency scans must resolve
  extras first.
- The duplicated generated schema JSON is excluded so scanners do not time
  out on generated data.
- zizmor already requires SHA-pinned actions and offline workflow lint with
  zero findings. That job stays in `.github/workflows/ci.yml`.

## Local commands

```sh
# After installing the pinned tools:
.github/scripts/install-gitleaks.sh .tools
.tools/gitleaks detect --source . --config .gitleaks.toml --redact
python3 -m pip install 'bandit[sarif]==1.9.4' 'semgrep==1.190.0' 'pip-audit==2.10.1' 'pyyaml==6.0.3'
python3 .github/scripts/check-language-coverage.py --root . --map security/language-coverage.yml
python3 .github/scripts/test-language-coverage.py
```

Local runs help you debug. They do not replace a CI run when you publish a
count.
