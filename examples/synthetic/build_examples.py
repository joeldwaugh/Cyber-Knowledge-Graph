"""Builds the SYNTHETIC example estate and tool cards used by the tests and the runbook dry run.

Every name, address and identifier here is invented. Addresses use the documentation ranges
(RFC 5737 203.0.113.0/24). Nothing describes a real organisation. Real estate and tool data load
only inside the organisation's own environment, through templates/estate_sync.py.

  python examples/synthetic/build_examples.py   # rewrites estate-example.json, tools-example.json
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from atlas_kg import SCHEMA_VERSION  # noqa: E402
from atlas_kg.ids import OPEN, edge_id  # noqa: E402
from atlas_kg.schema_rules import validate_doc  # noqa: E402

NOTICE = "SYNTHETIC EXAMPLE DATA - invented for tests and demos; not a real estate, organisation or tool inventory."
VF = "2026-01-01"


def V(i, label, conf=0.9, band="high", **kw):
    d = dict(id=i, pk=i, doc_type="vertex", label=label, schema_version=SCHEMA_VERSION, tier="T3", name=kw.pop("name", i),
             valid_from=VF, valid_to=OPEN, confidence=conf, confidence_band=band, confidence_reasons=kw.pop("why", []),
             confidence_model="conf@1.0", sor=kw.pop("sor", "example"), sor_key=i, classification="restricted", **kw)
    return d


def E(src, label, dst, dst_label, conf=0.9, band="high", dep=None, *, vf=VF, vt=OPEN, dst_pk=None,
      dst_container=None, **props):
    e = dict(id=edge_id(label, src, dst, vf), pk=src, doc_type="edge", label=label, schema_version=SCHEMA_VERSION,
             src=src, src_pk=src, dst=dst, dst_pk=dst_pk or dst, dst_label=dst_label, dst_name=dst, derived=False,
             owner_tier="T3", valid_from=vf, valid_to=vt, confidence=conf, confidence_band=band,
             evidence_kind="declared", attributed_to="mi-example-sync", authority="sync")
    if dep:
        e["dep_type"] = dep
    if dst_container:
        e["dst_container"] = dst_container
    if props:
        e["props"] = props
    return e


def estate_docs() -> list[dict]:
    db = "ci:example:db01"
    return [
        V(db, "Compute", name="db01 (example)", criticality="high", cov_endpoint="covered", cov_identity_auth="covered"),
        V("si:example:app1", "ServiceInstance", criticality="high", cov_endpoint="unknown"),
        V("si:example:app2", "ServiceInstance", 0.3, "low", why=["single_source", "weak_match"], cov_endpoint="not_covered"),
        V("bs:example:fares", "BusinessService", criticality="critical"),
        V("ts:example:dns", "TechService", is_hub=True),
        V("si:example:far", "ServiceInstance", cov_endpoint="queryable_at_source", coverage_at_source=["endpoint"]),
        V("bs:example:old", "BusinessService"),
        V("zone:internet", "NetworkZone", is_hub=True),
        V("ep:example:1", "ExposurePoint", name="203.0.113.5:443"),
        V("ep:example:2", "ExposurePoint", 0.1, "unverified", name="203.0.113.9:22", why=["not_in_cmdb", "single_source"]),
        V("chg:example:CHG1", "ChangeRecord"), V("chg:example:CHG2", "ChangeRecord"),
        V("ctl:example:1", "ControlImplementation"),
        V("user:example:alice", "UserAccount", cov_identity_auth="not_covered", criticality="high",
          coverage_gaps=["identity_auth:no_connector"]),
        V("sp:example:etl", "ServicePrincipal", cov_identity_auth="unknown", coverage_gaps=["identity_auth:not_evaluated"]),
        V("user:example:bob", "UserAccount", cov_identity_auth="queryable_at_source", criticality="medium",
          coverage_at_source=["identity_auth"]),
        V("grp:example:admins", "Group"),
        V("role:example:contributor", "IdentityRole"),
        # primary edges (mirrors are produced by the mirror job, never written here)
        E("si:example:app1", "runs_on", db, "Compute", dep="hard"),
        E("si:example:app2", "runs_on", db, "Compute", 0.3, "low", dep="hard"),
        E("ts:example:dns", "depends_on", db, "Compute", dep="hard"),
        E("si:example:app1", "realizes", "bs:example:fares", "BusinessService", dep="hard"),
        E(db, "depends_on", "si:example:app1", "ServiceInstance", dep="hard"),          # cycle
        E("si:example:far", "depends_on", "ts:example:dns", "TechService", dep="hard"),  # behind a hub
        E("si:example:far", "depends_on", "bs:example:fares", "BusinessService", dep="soft"),
        E("bs:example:old", "depends_on", "si:example:app1", "ServiceInstance", dep="hard", vt="2026-02-01"),  # closed
        E("ep:example:1", "in_zone", "zone:internet", "NetworkZone", address="203.0.113.5", port=443),
        E("ep:example:2", "in_zone", "zone:internet", "NetworkZone", 0.1, "unverified", address="203.0.113.9", port=22),
        E("si:example:app1", "exposed_via", "ep:example:1", "ExposurePoint"),
        E("si:example:app2", "exposed_via", "ep:example:2", "ExposurePoint", 0.1, "unverified"),
        E("chg:example:CHG1", "changes", db, "Compute", state="scheduled"),
        E("chg:example:CHG2", "changes", "si:example:app1", "ServiceInstance", state="scheduled"),
        E("ctl:example:1", "by_component", db, "Compute"),
        E("ctl:example:1", "implements", "nist80053@5.2.0:cm-4", "NistControl", dst_pk="nist80053@5.2.0",
          dst_container="frameworks"),
        E(db, "observed_by", "tool:example:edr", "Tool", dst_pk="tools:endpoint", dst_container="tools"),
        E("user:example:alice", "member_of", "grp:example:admins", "Group"),
        E("grp:example:admins", "assigned_role", "role:example:contributor", "IdentityRole",
          scope_id=db, is_privileged=True, assignment_type="eligible"),
        E("sp:example:etl", "assigned_role", "role:example:contributor", "IdentityRole",
          scope_id="si:example:app1", is_privileged=False, assignment_type="active"),
    ]


def T(i, domain, name, status="active", **kw):
    return dict(id=i, pk=f"tools:{domain}", doc_type="vertex", label="Tool", schema_version=SCHEMA_VERSION, tier="T2",
                key=i.split(":", 1)[1], name=name, tool_name=name, status=status, confidence=1.0,
                confidence_band="high", confidence_model="card-review@1.0", valid_from=VF, valid_to=OPEN, **kw)


def TE(card, label, dst, dst_pk, dst_label, **props):
    e = dict(id=edge_id(label, card["id"], dst, VF), pk=card["pk"], doc_type="edge", label=label,
             schema_version=SCHEMA_VERSION, src=card["id"], src_pk=card["pk"], dst=dst, dst_pk=dst_pk,
             dst_label=dst_label, dst_name=dst, dst_container="frameworks", derived=False, owner_tier="T2",
             valid_from=VF, valid_to=OPEN, confidence=1.0, confidence_band="high", authority="org_overlay")
    if props:
        e["props"] = props
    return e


def tool_docs() -> list[dict]:
    edr = T("tool:example:edr", "endpoint", "edr.query", mcp_server="example-edr", call_template="{\"query\": \"...\"}",
            requires_approval_hint=False, gateway_tool_ref="gateway:example.edr.query", answers=["process events"])
    old = T("tool:example:old", "endpoint", "old.query", status="retired", answers=["legacy"])
    ndr = T("tool:example:ndr", "network", "ndr.query", answers=["network sessions"])
    fw = T("tool:example:fw", "network", "fw.logs", answers=["firewall logs"])
    return [edr, old, ndr, fw,
            TE(edr, "tool_detects", "attack-ent@v20.0:T1059.001", "attack-ent@v20.0", "AttackTechnique", how="process events"),
            TE(old, "tool_detects", "attack-ent@v20.0:T1059.001", "attack-ent@v20.0", "AttackTechnique"),
            TE(ndr, "tool_implements", "d3fend@1.6.0:D3-NTA", "d3fend@1.6.0", "D3Technique"),
            TE(ndr, "emits", "ocsf@1.9.0:class:4001", "ocsf@1.9.0", "OcsfClass"),
            TE(fw, "emits", "ocsf@1.9.0:class:4001", "ocsf@1.9.0", "OcsfClass")]


def write():
    here = pathlib.Path(__file__).parent
    for name, docs in (("estate-example.json", estate_docs()), ("tools-example.json", tool_docs())):
        for d in docs:
            validate_doc(d)
        (here / name).write_text(json.dumps({"_notice": NOTICE, "documents": docs}, indent=1) + "\n")
        print("wrote", name, len(docs), "documents")


if __name__ == "__main__":
    write()
