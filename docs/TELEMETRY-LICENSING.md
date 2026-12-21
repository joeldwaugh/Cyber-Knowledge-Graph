# Telemetry coverage and licensing

Status: generic notes. Public vendor pages only (read 2026-10-29, America/New_York). Vendor
licensing changes often, so **check the linked pages and your own agreement before relying on any
row below.** This file does not say what any particular organization holds.

## Why licensing is in the graph at all

A telemetry source (a tool card in tier T2) can only supply a signal if the organization is
licensed for it and has turned it on. The coverage job (`src/atlas_kg/templates/coverage_job.py`)
writes one `telemetry_coverage` edge per expected (item, signal, source). Each edge carries a
status (`covered`, `partial`, `queryable_at_source`, `not_covered`, `unknown`) and, when the status is not `covered`, a
reason from the `CoverageReason` list in the schema.

Two reasons are about licensing:

| Reason | Meaning |
|---|---|
| `license_gap` | The license that provides this signal is **known** not to be held. |
| `license_unconfirmed` | The signal needs a license or add-on that has **not been confirmed** for this item's users or hosts. Treat as unknown, never as covered and never as a gap. |

A signal that has not been evaluated is `unknown` with reason `not_evaluated`, never blank.

## What stays out of this repository

- **Public product facts** go on tool cards: what a product emits, which plan includes it, how it
  is billed, where it runs.
- **Organization-specific facts** (is it licensed, onboarded, connected; the real tenant or
  workspace) are set by the tier T2 sync inside your environment, never in this repository.

## Signals that are commonly priced separately

Examples only. Billing models are the vendor's and can change.

| Need in the graph | Product | How it is typically licensed | Flag |
|---|---|---|---|
| Server, VM and Arc machine telemetry (process, vulnerability, file integrity) | Defender for Servers (Defender for Cloud) | Cloud plan, per server per hour [L4] | add-on |
| Cloud posture and attack paths | Defender CSPM | Cloud plan [L4] | add-on |
| SIEM correlation and long retention | Microsoft Sentinel | Cloud consumption; some Microsoft 365 plans include a data grant [L3] | consumption cost |
| Identity lifecycle, entitlement management, advanced access reviews | Entra ID Governance | Add-on or suite [L5] | add-on |
| Audit events with longer retention | Purview Audit (Premium) | Included in some plans, add-on for others [L6] | check plan |
| Industrial control system network monitoring | Defender for IoT (OT sites) | Cloud plan, per site [L7] | add-on |
| Azure resource and activity logs into Log Analytics | Azure Monitor | Ingestion and retention are consumption [L3] | consumption cost |

## Effect on the package

- **Schema:** `CoverageReason` includes `license_unconfirmed` and `license_gap`.
- **Coverage expectations** are registry data (`CoverageExpectation` documents), written inside your
  environment. Until license state is confirmed for a user group or host class, record
  `license_unconfirmed`, then `license_gap` or the real status once it is known.
- **Tool cards** keep public product facts only.
- **Cost-tiered telemetry:** a signal that is kept out of the SIEM for cost reasons but is still
  queryable in its source system is `queryable_at_source`, not `not_covered` (DESIGN 0.1 and 2.12).

## Questions to ask your licensing team

1. Which suites and plans do administrators, SOC staff and general users hold?
2. Which of the add-ons above are in place, planned or out of scope?
3. What agreement type applies (enterprise agreement, CSP, other)? This decides whether grants such as the Sentinel data benefit apply.

## Sources (read 2026-10-29)

- [L3] Microsoft Sentinel benefit for Microsoft 365 E5 and related plans: https://azure.microsoft.com/en-us/pricing/offers/sentinel-microsoft-365-offer
- [L4] Microsoft Defender for Cloud pricing: https://azure.microsoft.com/en-us/pricing/details/defender-for-cloud/
- [L5] Microsoft Entra ID Governance licensing fundamentals: https://learn.microsoft.com/en-us/entra/id-governance/licensing-fundamentals
- [L6] Microsoft Purview Audit (Premium): https://learn.microsoft.com/en-us/purview/audit-premium
- [L7] Microsoft Defender for IoT (OT) billing: https://learn.microsoft.com/en-us/azure/defender-for-iot/organizations/billing
