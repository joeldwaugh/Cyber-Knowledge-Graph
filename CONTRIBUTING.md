# Contributing

Thank you for your interest in Atlas Knowledge Graph. The project is a first cut: the code and
tests run against an in-memory stand-in, and nothing has been deployed. Most useful contributions
are bug reports, review of the design, and help closing items in `OPEN-ITEMS.md`.

> **Status:** this repository is currently private. The process below is how it will work once it
> is open to contributors. Unless stated otherwise, contributions are accepted under the license that
> applies to the files they change: Apache-2.0 for code and technical files, CC BY-NC 4.0 for
> documentation (see `LICENSE`).

## Ground rules

1. **No organization data.** Never commit real asset inventories, tool data, hostnames, tenant or
   subscription IDs, account names, credentials, keys, tokens or screenshots of real systems.
   Examples must be clearly synthetic (see `examples/synthetic/`; documentation addresses such as
   `203.0.113.0/24`; the `example` namespace).
2. **No employer-owned or confidential material.** Do not submit anything you do not have the
   right to share. That includes internal plans, vendor documents under NDA and internal product
   names.
3. **Public sources only for claims.** Cite the publisher's official page. Mark anything not
   confirmed from a primary source with `[check]`.
4. **The schema is the source of truth.** Change `schema/atlas-schema.yaml`, then run
   `python tools/gen_artifacts.py` and commit the regenerated files. CI-style check:
   `python tools/gen_artifacts.py --check`.
5. **Credentials never appear in documents.** Tool cards hold pointers, not secrets or access lists.
   To write a tool card, follow [docs/TOOL-CARD-AUTHORING.md](docs/TOOL-CARD-AUTHORING.md) and check it
   with `atlas-tool-card validate <file>`.
6. **Be kind.** Critique ideas, not people.

## Setup

```bash
uv venv --python 3.13 && source .venv/bin/activate
# Existing virtualenvs must uninstall atlas-kg first:
# uv pip uninstall atlas-kg
uv pip install -e '.[dev]'
tools/check.sh                     # generated files, schema lint, tests (no Azure needed)
```

Optional checks:

```bash
python tools/fetch_sources.py && pytest -m sources     # loader tests against the real public files
pytest -m cosmos                                       # needs the Cosmos emulator or a test account (see RUNBOOK.md)
```

Terraform tests (`fmt`, `validate`) run if `terraform` is installed. They never run `plan` or `apply`.

CI runs these checks on every pull request. If you publish a test count, cite the CI run URL. See [TESTING.md](TESTING.md).

## Pull requests

- Keep each pull request to one topic.
- Add or update tests. New loaders and templates need a test that runs without Azure.
- Update `CHANGELOG.md`, and `OPEN-ITEMS.md` if you open or close an item.
- Do not commit downloaded framework data, `out/`, `.terraform/`, state files, `*.tfvars`, PDFs or
  archives. `.gitignore` covers them; check `git status` anyway.
- Pin drift: if a publisher re-issues a pinned file, update `sources/fetched.lock.json` in its own
  pull request, with a note on what changed.

## Reporting a problem

Use a normal issue for bugs and design questions. For anything security-sensitive, follow
`SECURITY.md` instead. If you believe something private was committed by mistake, say so in the
issue title without repeating the material, so the maintainer can remove it.
