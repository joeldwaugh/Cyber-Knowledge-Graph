# Third-party notices

This repository does **not** contain any third-party framework data. `tools/fetch_sources.py`
downloads it from the publishers' official URLs into `.cache/sources/`, which is git-ignored.
The table records what license each publisher states, so a later decision to vendor (commit)
any of it can be made knowingly. Licenses were read from the publishers' repositories on
2026-12-03 (America/New_York). **This is a working note, not legal advice. Re-check the
publisher's current terms before redistributing.**

| Data | Publisher | License the publisher states | Redistribute in this repo? |
|---|---|---|---|
| MITRE ATT&CK (STIX data) | MITRE | MITRE's ATT&CK terms (`LICENSE.txt` in `mitre-attack/attack-stix-data`): a non-exclusive, royalty-free license to use for research, development and commercial purposes; any copy must reproduce MITRE's copyright designation and the license text | Allowed with MITRE's copyright notice and license text. **Not vendored: fetch.** |
| MITRE ATLAS | MITRE | Apache-2.0 (`mitre-atlas/atlas-data`) | Allowed under Apache-2.0 terms (license text, notices). **Not vendored: fetch.** |
| MITRE D3FEND | MITRE | MIT (`d3fend/d3fend-ontology`) | Allowed with the MIT notice. **Not vendored: fetch.** The mappings file is about 60 MB |
| OCSF schema | OCSF project | Apache-2.0 (`ocsf/ocsf-schema`) | Allowed under Apache-2.0 terms. **Not vendored: fetch** (the files come from the live schema server and their bytes have changed over time; see OI-23) |
| NIST SP 800-53 Rev 5 and OSCAL content | NIST | Public domain as a US government work, plus a CC0 1.0 waiver (`usnistgov/oscal-content`) | Allowed without conditions. **Not vendored: fetch** (the catalog is about 10 MB) |
| OpenTelemetry semantic conventions (core and GenAI) | OpenTelemetry project | Apache-2.0 | Allowed under Apache-2.0 terms. **Not vendored: fetch** |
| CoSAI telemetry RFC and addenda (`ws2-defenders`) | CoSAI / OASIS Open Projects | Apache-2.0 | Allowed under Apache-2.0 terms. **Not vendored: fetch** |
| CoSAI Risk Map (`secure-ai-tooling`) | CoSAI / OASIS Open Projects | Apache-2.0 | Allowed under Apache-2.0 terms. **Not vendored: fetch** |

## Why everything is fetched rather than committed

1. **Size.** The downloads total about 213 MB. The repository without them is a few MB.
2. **Freshness.** Publishers re-issue files. The pin and hash mechanism makes each change a
   reviewed one, and a fetch always starts from the official source.
3. **Attribution burden.** Committing the data would mean carrying each publisher's notice and
   license text with it. Fetching avoids that, and the data is then never "ours".

## Marks and names

ATT&CK®, MITRE ATLAS™ and D3FEND™ are MITRE marks. OCSF, OpenTelemetry, CoSAI and NIST names
belong to their owners. This project is not affiliated with or endorsed by any of them.

## Tools this project uses

The Python packages listed in `pyproject.toml` (`azure-cosmos`, `azure-identity`, `pyyaml`,
`jsonschema`, `mcp`, `rfc8785`, `cryptography`, and for development `pytest`, `linkml`, `pydantic`) and Terraform's
`azurerm` provider keep their own licenses. Check them before distributing a build.

| Package | Version pin | Publisher | License | Use |
|---|---|---|---|---|
| `rfc8785` | `0.1.4` | Trail of Bits (`trailofbits/rfc8785.py`) | Apache-2.0 | RFC 8785 JSON Canonicalization Scheme for shelf manifest hashes and gateway audit-reference payloads |
| `cryptography` | `>=42` | PyCA (`pyca/cryptography`) | Apache-2.0 OR BSD-3-Clause | Ed25519 verification of signed `gateway_audit_ref` objects |
| [azure-cosmos](https://github.com/Azure/azure-sdk-for-python) | `>=4.17.1` | Microsoft | MIT | Cosmos DB client |
| [azure-identity](https://github.com/Azure/azure-sdk-for-python) | `>=1.27.0` | Microsoft | MIT | Entra ID credentials |
| [PyYAML](https://pyyaml.org/) | `>=6.0` | PyYAML contributors | MIT | YAML loaders and language-coverage map |
| [jsonschema](https://github.com/python-jsonschema/jsonschema) | `>=4.26` | jsonschema contributors | MIT | JSON Schema validation |
| [mcp](https://github.com/modelcontextprotocol/python-sdk) | `>=2.3,<3` | MCP / Linux Foundation | MIT | MCP servers |
| [pytest](https://github.com/pytest-dev/pytest) | `>=8` | pytest-dev | MIT | Test runner (`[dev]` extra) |
| [LinkML](https://github.com/linkml/linkml) | `>=1.12.1` | LinkML project | Apache-2.0 | Schema lint and generation (`[dev]` extra) |
| [Pydantic](https://github.com/pydantic/pydantic) | `>=2.14` | Pydantic Services Inc. and contributors | MIT | Generated models (`[dev]` extra) |
| [setuptools](https://github.com/pypa/setuptools) | `>=75` | PyPA | MIT | Build backend |
| [Terraform](https://github.com/hashicorp/terraform) | `>= 1.9.0` (CI uses `1.17.3`) | HashiCorp | BUSL-1.1 | IaC for Cosmos DB, RBAC, and snapshot storage. Called as an external program; not vendored. |
| [azurerm provider](https://github.com/hashicorp/terraform-provider-azurerm) | `~> 5.12` | HashiCorp | MPL-2.0 | Azure resources in `infra/terraform/` |

`rfc8785` is a runtime dependency. Its license text is the Apache License 2.0, the same license
that applies to this repository's code. Parts of that library are adapted from Andrew Rundgren's
reference implementation, which is also Apache-2.0.

`cryptography` is a runtime dependency used only to verify Ed25519 signatures. It is dual-licensed
under Apache-2.0 or BSD-3-Clause.

## CI actions and security scanners

These tools and GitHub Actions run in CI. They are not vendored. Pins match
[thread-architecture](https://github.com/joeldwaugh/thread-architecture) at `a03c03b` (formerly Agentic-AI-Control-Plane)
where the same action is used.

| Component | Role | License | Attribution |
|---|---|---|---|
| [actions/checkout](https://github.com/actions/checkout) `v7.0.1` (`3d3c42e5aac5ba805825da76410c181273ba90b1`) | Check out the repository | MIT | GitHub |
| [actions/setup-python](https://github.com/actions/setup-python) `v7.1.0` (`6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`) | Install Python 3.13 | MIT | GitHub |
| [actions/upload-artifact](https://github.com/actions/upload-artifact) `v7.0.2` (`cf430e030ddbb5b0abf93d22962f4752f3646cd9`) | Store CI and scanner artifacts for 90 days | MIT | GitHub |
| [actions/download-artifact](https://github.com/actions/download-artifact) `v8.0.2` (`9000827ccba6bdab643e8b6fd33ac0654aef8333`) | Collect scanner artifacts for the summary and issue-sync jobs | MIT | GitHub |
| [actions/cache](https://github.com/actions/cache) `v6.1.0` (`55cc8345863c7cc4c66a329aec7e433d2d1c52a9`) | Cache downloaded public framework files | MIT | GitHub |
| [actions/dependency-review-action](https://github.com/actions/dependency-review-action) `v5.0.1` (`bbc44d14a204704ccc493733616cd1e93a0321ec`) | Pull-request dependency review | MIT | GitHub |
| [hashicorp/setup-terraform](https://github.com/hashicorp/setup-terraform) `v4.0.1` (`dfe3c3f87815947d99a8997f908cb6525fc44e9e`) | Install Terraform 1.17.3 in CI | MPL-2.0 | HashiCorp |
| [github/codeql-action](https://github.com/github/codeql-action) `v4.39.7` (`536ab0cf61cdc964bbc218ac93b5274e7c297b2c`) | CodeQL init, analyze, and SARIF upload | MIT | GitHub. CodeQL CLI terms also apply. |
| [google/osv-scanner-action](https://github.com/google/osv-scanner-action) `v2.8.1` (`b063649de1d90608953d3544d68935524358a428`) | OSV-Scanner GitHub Action | Apache-2.0 | Google LLC |
| [aquasecurity/trivy-action](https://github.com/aquasecurity/trivy-action) `v0.36.0` (`ed142fd0673e97e23eac54620cfb913e5ce36c25`) | Trivy filesystem and config scan action | Apache-2.0 | Aqua Security |
| [ossf/scorecard-action](https://github.com/ossf/scorecard-action) `v2.6.0` (`23f22cd43608bae7a1f1fa2603d7314dee9538a5`) | OpenSSF Scorecard | Apache-2.0 | OpenSSF |
| [zizmor](https://github.com/zizmorcore/zizmor) `v1.34.0` | Offline lint of GitHub Actions workflows | MIT | zizmor contributors |
| [Semgrep CE](https://github.com/semgrep/semgrep) `1.190.0` | Pattern SAST with public registry rulesets | LGPL-2.1 | Semgrep contributors. Registry rules keep their publisher terms. |
| [Bandit](https://github.com/PyCQA/bandit) `1.9.4` | Python SAST | Apache-2.0 | PyCQA |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Dependency vulnerability scan | Apache-2.0 | Google LLC |
| [pip-audit](https://github.com/pypa/pip-audit) `2.10.1` | PyPI advisory scan of resolved extras | Apache-2.0 | PyPA |
| [gitleaks](https://github.com/gitleaks/gitleaks) `v8.30.1` | Secret scan of diffs and weekly full history | MIT | Gitleaks contributors |
| [Trivy](https://github.com/aquasecurity/trivy) `v0.77.0` | Filesystem and Terraform/HCL config scan | Apache-2.0 | Aqua Security |
| [PyYAML](https://github.com/yaml/pyyaml) `6.0.3` | Reads `security/language-coverage.yml` in the language-coverage job | MIT | PyYAML contributors |
| [Dependabot](https://docs.github.com/en/code-security/dependabot) | Weekly version updates for pip, GitHub Actions, and Terraform | GitHub service | GitHub |
| Python 3.13 | Runtime and CI | PSF License | Python Software Foundation |
| [Azure Cosmos DB Linux emulator](https://learn.microsoft.com/azure/cosmos-db/emulator-linux) image `mcr.microsoft.com/cosmosdb/linux/azure-cosmos-emulator:vnext-EN20261123` | CI service for cosmos-marked tests | Microsoft container terms | Microsoft. Digest-pinned in `.github/workflows/ci.yml`. |

## License of this repository

This repository's own code and documentation are dual-licensed: Apache-2.0 for code and technical
files, CC BY-NC 4.0 for documentation. See `LICENSE`. The publisher licenses above apply only to
the public data the tools download.
