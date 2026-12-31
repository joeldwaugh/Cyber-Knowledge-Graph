"""Read-only graph MCP server (DESIGN 5). Every tool is a fixed query template with its own caps;
there is no free-form query tool. Estate tools are registered only when this deployment holds the
restricted estate read role (ATLAS_ENABLE_ESTATE=1).

Run:  atlas-graph-mcp [--transport stdio|streamable-http]
Env:  ATLAS_COSMOS_ENDPOINT, ATLAS_COSMOS_DATABASE (default atlas), ATLAS_ENABLE_ESTATE,
      ATLAS_AUDIT_LOG (JSON lines; default stderr). Auth to Cosmos: DefaultAzureCredential
      (managed identity in Azure). Callers reach this server through the MCP gateway, which
      authenticates them and decides permission; this server never writes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
import time
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from . import LOADER_VERSION, traverse as T
from .ids import now_iso
from .store import Containers

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)
from .config import get_config


def max_rows() -> int:
    """Rows per result list (configured default, clamped to the ceiling for the current mode)."""
    cfg = get_config()
    return int(cfg.clamp_value("max_rows", cfg.defaults["max_rows"]))
FRAMEWORKS_FOR = {"technique_tools": ["attack-ent"], "ocsf_class_fields": ["ocsf"], "d3fend_tools": ["d3fend"],
                  "atlas_detections": [], "must_gaps": [], "framework_status": []}

log = logging.getLogger("atlas.audit")


def _setup_audit() -> None:
    if log.handlers:
        return
    path = os.environ.get("ATLAS_AUDIT_LOG")
    h = logging.FileHandler(path) if path else logging.StreamHandler(sys.stderr)   # never stdout (stdio transport)
    h.setFormatter(logging.Formatter("%(message)s"))
    log.addHandler(h)
    log.setLevel(logging.INFO)
    log.propagate = False


def _trim(x: Any) -> Any:
    n = max_rows()
    if isinstance(x, list) and len(x) > n:
        return x[:n] + [{"truncated": len(x) - n}]
    if isinstance(x, dict):
        return {k: _trim(v) for k, v in x.items()}
    return x


def _limits(max_hops: int | None, max_visits: int | None, ru_budget: float | None, base: T.Limits) -> T.Limits:
    kw = {k: v for k, v in (("max_hops", max_hops), ("max_visits", max_visits), ("ru_budget", ru_budget)) if v}
    from dataclasses import replace
    return replace(base, **kw).clamp()


def build_server(c: Containers, *, estate_enabled: bool | None = None) -> MCPServer:
    _setup_audit()
    estate_enabled = (c.estate is not None) if estate_enabled is None else estate_enabled
    srv = MCPServer(name="atlas-graph", title="Chartthread knowledge graph (read only)", version=LOADER_VERSION,
                    instructions="Fixed, capped read-only queries over the Chartthread graph. Every answer carries "
                                 "confidence bands and an as-of time. Change review is advice, never approval.")

    def snapshot(tool: str, as_of: str | None) -> dict:
        snap = {"as_of": as_of or now_iso()}
        for fw in FRAMEWORKS_FOR.get(tool, []):
            try:
                snap[fw] = T.pointer(c.frameworks, fw).get("current")
            except Exception:  # noqa: BLE001
                snap[fw] = None
        return snap

    def run(tool: str, fn, params: dict, as_of: str | None = None) -> dict:
        t0 = time.monotonic()
        snap = snapshot(tool, as_of)
        sid = hashlib.sha256(json.dumps(snap, sort_keys=True).encode()).hexdigest()[:16]
        status, out = "ok", None
        try:
            out = fn()
            return _trim({**out, "snapshot_id": sid, "snapshot": snap})
        except LookupError as e:
            status = "not_found"
            return {"error": str(e), "snapshot_id": sid}
        finally:
            log.info(json.dumps({"ts": now_iso(), "tool": tool, "params": params, "snapshot_id": sid, "snapshot": snap,
                                 "status": status, "ru": (out or {}).get("ru"), "stopped": (out or {}).get("stopped"),
                                 "ms": round((time.monotonic() - t0) * 1000)}, default=str))

    if estate_enabled:
        @srv.tool(name="blast_radius", title="Blast radius of an asset", annotations=READ_ONLY,
                  description="If this asset goes down, what else is impacted? Walks impact edges (hard dependencies "
                              "by default) and splits impacted from possible by path confidence. Hubs are reported, "
                              "not expanded. Caps: hops (max 6), visits, RU budget, 10 s.")
        def blast_radius(asset_id: str, min_band: str = "medium", include_soft: bool = False, expand_hubs: bool = False,
                         explain: bool = False, as_of: str | None = None, max_hops: int | None = None,
                         max_visits: int | None = None, ru_budget: float | None = None) -> dict:
            lim = _limits(max_hops, max_visits, ru_budget, T.Limits(expand_hubs=expand_hubs))
            deps = ("hard", "soft") if include_soft else ("hard",)
            return run("blast_radius", lambda: T.blast_radius(c.estate, asset_id, min_band=min_band, dep_types=deps,
                                                              limits=lim, as_of=as_of, explain=explain),
                       {"asset_id": asset_id, "min_band": min_band, "include_soft": include_soft}, as_of)

        @srv.tool(name="exposure", title="Publicly exposed assets", annotations=READ_ONLY,
                  description="Which assets are reachable from the internet zone? Never filtered by confidence: "
                              "weakest first, so unknown or unmanaged exposure is seen first.")
        def exposure(zone_id: str = "zone:internet", as_of: str | None = None) -> dict:
            return run("exposure", lambda: T.exposure(c.estate, zone_id=zone_id, as_of=as_of), {"zone_id": zone_id}, as_of)

        @srv.tool(name="change_review", title="Change impact review (advisory)", annotations=READ_ONLY,
                  description="Advisory review of a change record: downstream impact, exposure, controls, monitoring, "
                              "privileged access and clashing changes. Advice for the change board, never an approval.")
        def change_review(change_id: str, as_of: str | None = None) -> dict:
            return run("change_review", lambda: T.change_review(c.estate, change_id, as_of=as_of),
                       {"change_id": change_id}, as_of)

        @srv.tool(name="identity_reach", title="What an identity can reach", annotations=READ_ONLY,
                  description="If this account or service principal is compromised, which privileged scopes and "
                              "downstream items can it reach (nested groups, PIM-eligible and active roles)?")
        def identity_reach(principal_id: str, privileged_only: bool = True, as_of: str | None = None) -> dict:
            return run("identity_reach", lambda: T.identity_reach(c.estate, principal_id, as_of=as_of,
                                                                  privileged_only=privileged_only),
                       {"principal_id": principal_id, "privileged_only": privileged_only}, as_of)

        @srv.tool(name="coverage_gaps", title="Identity telemetry not covered", annotations=READ_ONLY,
                  description="Items with no identity telemetry coverage, with the reason. Says 'not covered', "
                              "never 'inactive'.")
        def coverage_gaps() -> dict:
            return run("coverage_gaps", lambda: T.coverage_gaps(c.estate), {})

    @srv.tool(name="technique_tools", title="Tools that detect an ATT&CK technique", annotations=READ_ONLY,
              description="ATT&CK technique id (e.g. T1059.001) -> active tool cards that detect it, how to call them, "
                          "and the gateway tool reference. The MCP gateway decides permission at call time.")
    def technique_tools(technique: str, domain: str = "attack-ent") -> dict:
        return run("technique_tools", lambda: T.technique_tools(c, technique, domain=domain),
                   {"technique": technique, "domain": domain})

    @srv.tool(name="ocsf_class_fields", title="CoSAI fields an OCSF class can carry", annotations=READ_ONLY,
              description="OCSF class uid (e.g. 2004) -> CoSAI Telemetry RFC fields it can carry, with coverage.")
    def ocsf_class_fields(class_uid: int) -> dict:
        return run("ocsf_class_fields", lambda: T.ocsf_class_fields(c, class_uid), {"class_uid": class_uid})

    @srv.tool(name="d3fend_tools", title="Tools for a D3FEND technique", annotations=READ_ONLY,
              description="D3FEND technique id (e.g. D3-NTA) -> artifacts it acts on and the tools that implement it "
                          "directly or emit the matching OCSF events.")
    def d3fend_tools(technique: str) -> dict:
        return run("d3fend_tools", lambda: T.d3fend_tools(c, technique), {"technique": technique})

    @srv.tool(name="atlas_detections", title="Detections for an ATLAS technique", annotations=READ_ONLY,
              description="ATLAS technique id (e.g. AML.T0051) -> CoSAI corpus attacks, correlation patterns and the "
                          "telemetry fields those patterns need (pinned to ATLAS v2026.08, exception E1).")
    def atlas_detections(technique: str) -> dict:
        return run("atlas_detections", lambda: T.atlas_detections(c, technique), {"technique": technique})

    @srv.tool(name="must_gaps", title="MUST fields a publication can't carry", annotations=READ_ONLY,
              description="Publication (ocsf | otel | aitf | odis) -> MUST-tier CoSAI fields it has no construct for, "
                          "with the asks that would close each gap.")
    def must_gaps(publication: str = "ocsf") -> dict:
        return run("must_gaps", lambda: T.must_gaps(c, publication=publication), {"publication": publication})

    @srv.tool(name="framework_status", title="Framework versions and locks", annotations=READ_ONLY,
              description="Current and previous version of a framework, pinned versions, and whether each shelf is locked.")
    def framework_status(framework: str) -> dict:
        return run("framework_status", lambda: T.framework_status(c, framework), {"framework": framework})

    return srv


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="atlas-graph-mcp")
    ap.add_argument("--transport", default="stdio", choices=["stdio", "streamable-http"])
    a = ap.parse_args(argv)
    from .store import connect
    build_server(connect()).run(transport=a.transport)
    return 0


if __name__ == "__main__":
    sys.exit(main())
