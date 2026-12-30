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

`rfc8785` is a runtime dependency. Its license text is the Apache License 2.0, the same license
that applies to this repository's code. Parts of that library are adapted from Andrew Rundgren's
reference implementation, which is also Apache-2.0.

`cryptography` is a runtime dependency used only to verify Ed25519 signatures. It is dual-licensed
under Apache-2.0 or BSD-3-Clause.

## License of this repository

This repository's own code and documentation are dual-licensed: Apache-2.0 for code and technical
files, CC BY-NC 4.0 for documentation. See `LICENSE`. The publisher licenses above apply only to
the public data the tools download.
