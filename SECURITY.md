# Security policy

## Scope

This repository contains code, a schema, tests, Terraform and documents for a knowledge graph. It
is meant to hold **no organization data and no credentials**. Two kinds of report matter:

1. **A vulnerability in the code or Terraform** (for example a path that lets a read-only server
   write, a way around separation of duties or the shelf lock, a Terraform default that enables
   key auth or public access).
2. **Private material committed by mistake** (credentials, tenant or subscription IDs, real
   hostnames, internal documents).

## Reporting

**Do not open a public issue with exploit details or with the private material itself.**

This repository is public. Private vulnerability reporting is enabled.

- Preferred: use GitHub's **Report a vulnerability** button on this repository
  (Security tab → Report a vulnerability). That opens a private advisory with the maintainer.
- Direct link: https://github.com/joeldwaugh/Cyber-Knowledge-Graph/security/advisories/new

For a mistaken commit of private material, say so in the report title without repeating the
material, so it can be removed and, where needed, rotated.

## What to expect

No response times are promised yet. The maintainer will acknowledge a report, decide whether it is
in scope, and record the outcome in `CHANGELOG.md` when a fix ships.

## Supported versions

Only the latest commit on the default branch. This is a first cut and has not been deployed.

## Design assumptions worth knowing before you report

- Neither MCP server authenticates callers itself. They are meant to sit behind an MCP gateway with
  Entra authentication (OI-19). A missing gateway is a deployment problem, not a code bug.
- The Cosmos emulator tests use the emulator's published well-known key. That key is public and
  only for the local emulator.
- Real accounts have key authentication disabled by the Terraform in `infra/terraform/`.
