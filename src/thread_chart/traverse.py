"""Query templates for the read-only graph MCP server (DESIGN 5).

Each template: plain-English intent, parameters, its own caps (hops, visits, fan-out, RU budget,
time), and expected answers on the synthetic example estate (tests/test_traverse.py). Templates
use only the store module (out_edges, read_vertices, query) plus plain Python.

Rules carried from the plan:
- confidence is annotated, never hidden; filtered answers say what was left out (2.9);
- hubs are reported, not expanded, unless asked (3.5);
- coverage gaps are reported as "not covered", never as "no activity" (2.12);
- change review is advice, never an approval (5c);
- valid time: every template takes as_of (default now).
"""
from __future__ import annotations

import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from typing import Sequence

from .config import get_config
from .ids import now_iso
from .store import (Budget, BudgetExceeded, Containers, DeadlineExceeded, out_edges, query,
                    read_vertices)

BANDS = ("unverified", "low", "medium", "high")

# Coverage statuses that mean "we can see this signal" (DESIGN 2.12). queryable_at_source is data that
# is not ingested into the SIEM, often for cost, but can be queried at the source system of record.
VISIBLE_COVERAGE = frozenset({"covered", "queryable_at_source"})
def max_hops_ceiling() -> int:
    """Production ceiling for max_hops (built-in default 6); the eval ceiling in eval mode."""
    return int(get_config().ceiling("max_hops"))

# Declared for the spec-usage check (tests/test_spec_usage.py): every label and filtered path a
# template uses must exist in the LinkML spec, and filtered paths must be indexed.
USES_EDGE_LABELS = {"impacts", "zone_contains", "exposes", "changes", "exposed_via", "implements_for",
                    "observed_by", "implements", "changed_by", "detected_by", "carries_field",
                    "implemented_by", "acts_on", "recorded_by", "emitted_by_tool", "member_of",
                    "assigned_role", "privileged_on", "tagged_on", "caught_by", "pattern_requires",
                    "closed_by", "telemetry_coverage", "subclass_of"}
USES_FILTER_PATHS = {"frameworks": {"/doc_type/?", "/label/?", "/pk/?", "/src/?", "/valid_from/?", "/valid_to/?",
                                    "/confidence_band/?", "/publication/?", "/coverage/?", "/field_tier/?", "/dst/?"},
                     "tools": {"/doc_type/?", "/label/?", "/pk/?", "/valid_from/?", "/valid_to/?",
                               "/confidence_band/?"},
                     "estate": {"/doc_type/?", "/label/?", "/pk/?", "/valid_from/?", "/valid_to/?",
                                "/confidence_band/?", "/dep_type/?", "/cov_identity_auth/?"}}


@dataclass(frozen=True)
class Limits:
    """Caps for one answer. None means "use the configured default" (config.py). Explicit values are
    clamped to the configured ceilings in production mode; in eval mode only the eval ceilings apply."""
    max_hops: int | None = None
    max_visits: int | None = None
    max_fanout: int | None = None
    ru_budget: float | None = None
    expand_hubs: bool | None = None
    time_limit_s: float | None = None
    template: str | None = field(default=None, compare=False)

    def clamp(self, template: str | None = None) -> "Limits":
        cfg = get_config()
        base = cfg.defaults_for(template or self.template)
        vals = {}
        for k in ("max_hops", "max_visits", "max_fanout", "ru_budget", "time_limit_s"):
            v = getattr(self, k)
            vals[k] = cfg.clamp_value(k, base[k] if v is None else v)
        hubs = self.expand_hubs if self.expand_hubs is not None else bool(base.get("expand_hubs", False))
        return replace(self, expand_hubs=hubs, **vals)


def template_limits(template: str, limits: "Limits | None" = None) -> Limits:
    """Resolve a template's limits: explicit Limits (None fields filled from config) or config defaults."""
    return (limits or Limits()).clamp(template)


def _budget(limits: Limits) -> Budget:
    return Budget(limits.ru_budget, deadline=time.monotonic() + limits.time_limit_s)


def band_of(score: float) -> str:
    c = get_config().confidence
    if score >= c["band_high"]:
        return "high"
    return "medium" if score >= c["band_medium"] else "low" if score >= c["band_low"] else "unverified"


# ---------------------------------------------------------------------------------- registry
_ptr_cache: dict[tuple[int, str], tuple[float, dict]] = {}


def pointer(frameworks, framework: str) -> dict:
    """Registry pointer fw:<framework>, cached ~60 s (DESIGN 2.5)."""
    k = (id(frameworks), framework)
    hit = _ptr_cache.get(k)
    if hit and time.monotonic() - hit[0] < float(get_config().defaults["pointer_ttl_s"]):
        return hit[1]
    p = frameworks.read_item(item=f"fw:{framework}", partition_key="registry")
    _ptr_cache[k] = (time.monotonic(), p)
    return p


def clear_pointer_cache() -> None:
    _ptr_cache.clear()


def resolve_version(frameworks, framework: str, slot: str = "current") -> str:
    v = pointer(frameworks, framework).get(slot)
    if not v:
        raise LookupError(f"framework {framework} has no {slot} version")
    return v


# ---------------------------------------------------------------------------------- walking
@dataclass
class Reached:
    id: str
    pk: str
    hop: int
    parent: str | None
    via: str | None
    edge_conf: float
    path_conf: float = 1.0
    label: str | None = None
    dep_type: str | None = None


@dataclass
class WalkResult:
    start: str
    reached: dict[str, Reached] = field(default_factory=dict)
    hubs_reported: list[str] = field(default_factory=list)
    fanout_truncated: list[str] = field(default_factory=list)
    stopped: str | None = None  # max_visits | ru_budget | time_limit | None


class _Stop(Exception):
    pass


def walk(container, start_id: str, start_pk: str, labels: Sequence[str], *, limits: Limits,
         bands: Sequence[str], as_of: str, dep_types: Sequence[str] | None = None,
         budget: Budget | None = None) -> WalkResult:
    """Breadth-first walk, one frontier query per hop. Visited set (no cycles); hop, visit,
    fan-out, RU and time caps; hubs recorded but not expanded unless limits.expand_hubs."""
    limits = limits.clamp()
    budget = budget or _budget(limits)
    res = WalkResult(start=start_id)
    seen = {start_id}
    frontier = [start_pk]
    extra, xp = "", []
    if dep_types:
        extra = "AND ARRAY_CONTAINS(@deps, c.dep_type) "
        xp = [{"name": "@deps", "value": list(dep_types)}]
    try:
        for hop in range(1, limits.max_hops + 1):
            if not frontier:
                break
            per_src: dict[str, int] = defaultdict(int)
            nxt: list[str] = []
            for e in out_edges(container, frontier, labels, as_of=as_of, bands=bands, budget=budget,
                               extra=extra, extra_params=xp):
                per_src[e["src"]] += 1
                if per_src[e["src"]] > limits.max_fanout:
                    if e["src"] not in res.fanout_truncated:
                        res.fanout_truncated.append(e["src"])
                    continue
                d = e["dst"]
                if d in seen:
                    continue
                seen.add(d)
                r = Reached(d, e["dst_pk"], hop, e["src"], e.get("via") or e["label"],
                            float(e.get("confidence") or 0.0), label=e.get("dst_label"), dep_type=e.get("dep_type"))
                res.reached[d] = r
                if e.get("dst_is_hub") and not limits.expand_hubs:
                    res.hubs_reported.append(d)
                elif hop < limits.max_hops:
                    nxt.append(r.pk)
                if len(res.reached) >= limits.max_visits:
                    res.stopped = "max_visits"
                    raise _Stop
            frontier = nxt
    except _Stop:
        pass
    except BudgetExceeded:
        res.stopped = "ru_budget"
    except DeadlineExceeded:
        res.stopped = "time_limit"
    return res


def path_confidence(res: WalkResult, vertices: dict[str, dict]) -> None:
    """Weakest link: min of every edge and vertex confidence on the (BFS shortest) path. Can
    understate, never overstate, an item's confidence."""
    memo: dict[str, float] = {}

    def score(i: str) -> float:
        if i in memo:
            return memo[i]
        r = res.reached[i]
        v = float(vertices.get(i, {}).get("confidence", 0.0) or 0.0)
        parent = 1.0 if r.parent == res.start or r.parent not in res.reached else score(r.parent)
        memo[i] = min(parent, r.edge_conf, v)
        return memo[i]

    for i, r in res.reached.items():
        r.path_conf = score(i)


def _path(res: WalkResult, i: str) -> list[str]:
    out = [i]
    while res.reached.get(out[-1]) and res.reached[out[-1]].parent and res.reached[out[-1]].parent != res.start:
        out.append(res.reached[out[-1]].parent)
    return [res.start] + list(reversed(out))


def _coverage_line(rows: list[dict], signal: str = "endpoint") -> str:
    key = f"cov_{signal}"
    states = Counter((r.get(key) or "unknown") for r in rows)
    at_source = states.get("queryable_at_source", 0)
    gaps = len(rows) - states.get("covered", 0) - at_source
    if not rows:
        return "no items"
    detail = ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in sorted(states.items())
                       if s not in VISIBLE_COVERAGE)
    line = f"{gaps} of {len(rows)} items have no {signal} telemetry coverage" + (f" ({detail})" if detail else "")
    if at_source:
        line += f"; {at_source} not in the SIEM but queryable at source (not a blind spot)"
    return line


# ---------------------------------------------------------------------------------- (b) blast radius
def blast_radius(estate, start_id: str, *, min_band: str = "medium", dep_types: Sequence[str] | None = ("hard",),
                 limits: Limits | None = None, as_of: str | None = None, explain: bool = False) -> dict:
    """(b) If asset X goes down, what else is impacted? One walk over `impacts` mirrors that
    includes low links, then split into impacted (path band >= min_band) and possible."""
    as_of = as_of or now_iso()
    limits = template_limits("blast_radius", limits)
    budget = _budget(limits)
    res = walk(estate, start_id, start_id, ["impacts"], limits=limits, bands=("high", "medium", "low"),
               as_of=as_of, dep_types=dep_types, budget=budget)
    try:
        verts = read_vertices(estate, [(r.id, r.pk) for r in res.reached.values()], budget)
    except (BudgetExceeded, DeadlineExceeded) as e:
        verts, res.stopped = {}, "ru_budget" if isinstance(e, BudgetExceeded) else "time_limit"
    path_confidence(res, verts)
    floor = BANDS.index(min_band)
    rows = []
    for r in res.reached.values():
        v = verts.get(r.id, {})
        row = {"id": r.id, "label": v.get("label", r.label), "name": v.get("name"), "hop": r.hop, "via": r.via,
               "dep_type": r.dep_type, "criticality": v.get("criticality"), "owner": v.get("owner_ref"),
               "band": v.get("confidence_band"), "why": v.get("confidence_reasons", []),
               "path_band": band_of(r.path_conf), "is_hub": r.id in res.hubs_reported,
               "cov_endpoint": v.get("cov_endpoint") or "unknown", "sor_url": v.get("sor_url")}
        if explain:
            row["path"] = _path(res, r.id)
        rows.append(row)
    impacted = [x for x in rows if BANDS.index(x["path_band"]) >= floor]
    possible = [x for x in rows if BANDS.index(x["path_band"]) < floor]
    summary = f"{len(impacted)} items impacted ({'/'.join(b for b in BANDS[floor:][::-1])})"
    if possible:
        summary += f"; {len(possible)} more possible (weaker links)"
    if res.stopped:
        summary += f"; partial answer, stopped at {res.stopped}"
    return {"template": "blast_radius", "start": start_id, "as_of": as_of, "summary": summary,
            "impacted": impacted, "possible": possible, "hubs_not_expanded": res.hubs_reported,
            "fanout_truncated": res.fanout_truncated, "stopped": res.stopped, "ru": round(budget.used, 1),
            "band_mix": {b: sum(1 for x in impacted if x["path_band"] == b) for b in BANDS},
            "coverage_line": _coverage_line(rows, "endpoint")}


# ---------------------------------------------------------------------------------- (a) exposure
def exposure(estate, *, zone_id: str = "zone:internet", as_of: str | None = None,
             limits: Limits | None = None) -> dict:
    """(a) Which assets are publicly exposed? zone -zone_contains-> ExposurePoint -exposes-> item.
    No confidence filter on purpose: items seen only by the external scan (not_in_cmdb) are the
    most urgent. Sorted weakest first (the "needs correlation" view). Exposed blind spots flagged."""
    as_of = as_of or now_iso()
    limits = template_limits("exposure", limits)
    budget = _budget(limits)
    all_bands = list(BANDS)
    stopped = None
    rows: list[dict] = []
    try:
        eps = [e for e in out_edges(estate, [zone_id], ["zone_contains"], as_of=as_of, bands=all_bands, budget=budget)
               if e.get("dst_label") == "ExposurePoint"][: limits.max_fanout]
        ep_by_id = {e["dst"]: e for e in eps}
        for e in out_edges(estate, [x["dst_pk"] for x in eps], ["exposes"], as_of=as_of, bands=all_bands,
                           budget=budget):
            ep = ep_by_id[e["src"]]
            rows.append({"exposure_point": e["src"], "exposure_name": ep.get("dst_name"), "ep": ep.get("props") or {},
                         "item": e["dst"], "item_pk": e["dst_pk"], "item_label": e.get("dst_label"),
                         "edge_band": e["confidence_band"]})
            if len(rows) >= limits.max_visits:
                stopped = "max_visits"
                break
        verts = read_vertices(estate, [(r["item"], r["item_pk"]) for r in rows]
                              + [(i, i) for i in ep_by_id], budget)
    except BudgetExceeded:
        verts, stopped = {}, "ru_budget"
    except DeadlineExceeded:
        verts, stopped = {}, "time_limit"
    for r in rows:
        v = verts.get(r["item"], {})
        epv = verts.get(r["exposure_point"], {})
        blind = [s for s in ("cov_cloud_control_plane", "cov_endpoint")
                 if (v.get(s) or "unknown") not in VISIBLE_COVERAGE]
        at_source = [s.removeprefix("cov_") for s in ("cov_cloud_control_plane", "cov_endpoint")
                     if v.get(s) == "queryable_at_source"]
        r.update(name=v.get("name"), owner=v.get("owner_ref"), sor_url=v.get("sor_url"),
                 band=v.get("confidence_band") or "unverified", why=v.get("confidence_reasons", []),
                 ep_band=epv.get("confidence_band"), ep_why=epv.get("confidence_reasons", []),
                 criticality=v.get("criticality"), blind_spots=[b.removeprefix("cov_") for b in blind],
                 queryable_at_source=at_source,
                 top_finding=bool(blind) or "not_in_cmdb" in (v.get("confidence_reasons", []) + epv.get("confidence_reasons", [])))
    rows.sort(key=lambda r: (BANDS.index(r["band"]), not r["top_finding"]))
    mix = Counter(r["band"] for r in rows)
    return {"template": "exposure", "as_of": as_of, "zone": zone_id, "rows": rows,
            "summary": f"{len(rows)} exposed items; band mix " + ", ".join(f"{b} {mix.get(b, 0)}" for b in BANDS[::-1]),
            "needs_correlation": [r["item"] for r in rows if r["band"] in ("low", "unverified")],
            "stopped": stopped, "ru": round(budget.used, 1)}


# ---------------------------------------------------------------------------------- (c) change review
def change_review(estate, change_id: str, *, as_of: str | None = None,
                  limits: Limits | None = None) -> dict:
    """(c) Advisory review of a proposed change: downstream impact, exposure, controls,
    monitoring, privileged access, clashing changes. Advice to the change board, never an approval."""
    as_of = as_of or now_iso()
    limits = template_limits("change_review", limits)
    budget = _budget(limits)
    all_bands = list(BANDS)
    report, stopped = [], None
    try:
        cis = list(out_edges(estate, [change_id], ["changes"], as_of=as_of, bands=all_bands, budget=budget))
        ci_verts = read_vertices(estate, [(c["dst"], c["dst_pk"]) for c in cis], budget)
        for ci in cis:
            own = defaultdict(list)  # everything stored in the CI's own partition: one query
            for e in out_edges(estate, [ci["dst_pk"]], ["exposed_via", "implements_for", "observed_by", "privileged_on"],
                               as_of=as_of, bands=all_bands, budget=budget):
                own[e["label"]].append(e)
            hard = walk(estate, ci["dst"], ci["dst_pk"], ["impacts"], limits=replace(limits, max_hops=min(get_config().template_value("change_review", "hard_max_hops"),
                                                                   limits.max_hops)),
                        bands=all_bands, as_of=as_of, dep_types=("hard",), budget=budget)
            anyd = walk(estate, ci["dst"], ci["dst_pk"], ["impacts"], limits=limits, bands=all_bands, as_of=as_of,
                        dep_types=None, budget=budget)
            ctrl = list(out_edges(estate, [e["dst_pk"] for e in own["implements_for"]], ["implements"], as_of=as_of,
                                  bands=all_bands, budget=budget)) if own["implements_for"] else []
            one_hop = [r.pk for r in anyd.reached.values() if r.hop == 1] + [ci["dst_pk"]]
            clashes = [e for e in out_edges(estate, one_hop, ["changed_by"], as_of=as_of, bands=all_bands, budget=budget)
                       if e["dst"] != change_id and (e.get("props") or {}).get("state") == "scheduled"]
            v = ci_verts.get(ci["dst"], {})
            report.append({
                "ci": ci["dst"], "ci_name": ci.get("dst_name"), "ci_band": v.get("confidence_band") or ci["confidence_band"],
                "hard_downstream": len(hard.reached),
                "any_downstream": len(anyd.reached),
                "business_services": sorted({r.id for r in anyd.reached.values() if r.label == "BusinessService"}),
                "exposure": [e.get("dst_name") or e["dst"] for e in own["exposed_via"]],
                "controls": sorted({e.get("dst_name") or e["dst"] for e in ctrl}),
                "monitoring": [e.get("dst_name") or e["dst"] for e in own["observed_by"]],
                "privileged_access": [{"principal": e["dst"], "assignment_type": (e.get("props") or {}).get("assignment_type")}
                                      for e in own["privileged_on"]],
                "overlapping_changes": sorted({e["dst"] for e in clashes}),
                "endpoint_coverage": v.get("cov_endpoint") or "unknown",
                "walk_stopped": hard.stopped or anyd.stopped})
    except BudgetExceeded:
        stopped = "ru_budget"
    except DeadlineExceeded:
        stopped = "time_limit"
    low = sum(1 for r in report if r["ci_band"] in ("low", "unverified"))
    line = f"{len(report)} changed CIs; {low} are low confidence or unverified."
    if low or stopped or any(r["walk_stopped"] for r in report):
        line += " Findings mean 'no known impact', not 'no impact'."
    return {"template": "change_review", "change": change_id, "as_of": as_of, "confidence_line": line,
            "cis": report, "advisory_only": True, "stopped": stopped, "ru": round(budget.used, 1)}


# ---------------------------------------------------------------------------------- identity blast radius
def identity_reach(estate, principal_id: str, *, as_of: str | None = None, privileged_only: bool = True,
                   limits: Limits | None = None) -> dict:
    """If this account / service principal is compromised, what can it reach?
    member_of (nested groups) -> assigned_role (with scope) -> scope item -> impacts."""
    as_of = as_of or now_iso()
    limits = template_limits("identity_reach", limits)
    budget = _budget(limits)
    all_bands = list(BANDS)
    groups = walk(estate, principal_id, principal_id, ["member_of"], limits=replace(limits, max_hops=get_config().clamp_value(
                      "max_hops", get_config().template_value("identity_reach", "group_max_hops"))),
                  bands=all_bands, as_of=as_of, budget=budget)
    holders = [principal_id] + [g for g in groups.reached if g not in groups.hubs_reported]
    scopes: dict[str, dict] = {}
    stopped = groups.stopped
    try:
        for e in out_edges(estate, holders, ["assigned_role"], as_of=as_of, bands=all_bands, budget=budget):
            p = e.get("props") or {}
            if privileged_only and not p.get("is_privileged"):
                continue
            sid = p.get("scope_id")
            if sid:
                scopes.setdefault(sid, {"scope": sid, "roles": [], "via": []})
                scopes[sid]["roles"].append({"role": e["dst"], "assignment_type": p.get("assignment_type"),
                                             "holder": e["src"]})
    except BudgetExceeded:
        stopped = "ru_budget"
    reach = []
    for sid in list(scopes)[: limits.max_fanout]:
        r = walk(estate, sid, sid, ["impacts"], limits=limits, bands=all_bands, as_of=as_of, dep_types=None,
                 budget=budget)
        stopped = stopped or r.stopped
        reach.append({**scopes[sid], "downstream": sorted(r.reached), "hubs_not_expanded": r.hubs_reported})
    eligible = sum(1 for s in scopes.values() for x in s["roles"] if x["assignment_type"] == "eligible")
    return {"template": "identity_reach", "principal": principal_id, "as_of": as_of,
            "groups": sorted(groups.reached), "large_groups_not_expanded": groups.hubs_reported,
            "scopes": reach, "summary": f"{len(scopes)} privileged scopes ({eligible} via PIM-eligible assignments)",
            "stopped": stopped, "ru": round(budget.used, 1)}


# ---------------------------------------------------------------------------------- (d) coverage gaps
SQL_COVERAGE_GAPS = ("SELECT c.id, c.label, c.name, c.owner_ref, c.criticality, c.confidence_band, "
                     "c.cov_identity_auth AS status, c.coverage_gaps FROM c "
                     "WHERE c.doc_type = 'vertex' AND ARRAY_CONTAINS(@labels, c.label) "
                     "AND c.valid_to > @now "
                     "AND (NOT IS_DEFINED(c.cov_identity_auth) OR "
                     "(c.cov_identity_auth != 'covered' AND c.cov_identity_auth != 'queryable_at_source'))")
SQL_COVERAGE_AT_SOURCE = ("SELECT c.id, c.label, c.name, c.owner_ref, c.criticality FROM c "
                          "WHERE c.doc_type = 'vertex' AND ARRAY_CONTAINS(@labels, c.label) "
                          "AND c.valid_to > @now AND c.cov_identity_auth = 'queryable_at_source'")
_CRIT = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4, None: 5}
IDENTITY_RELEVANT = ["UserAccount", "ServicePrincipal", "ManagedIdentity", "Compute", "BusinessApplication"]


def coverage_gaps(estate, *, labels: Sequence[str] = IDENTITY_RELEVANT, now: str | None = None,
                  limits: Limits | None = None) -> dict:
    """(d) Which items have no identity telemetry coverage? Wording: 'not covered', never 'inactive'.
    Items whose identity telemetry is not in the SIEM but queryable at the source are not gaps; they
    are listed separately under queryable_at_source."""
    budget = _budget(template_limits("coverage_gaps", limits))
    params = {"@labels": list(labels), "@now": now or now_iso()}
    rows = query(estate, SQL_COVERAGE_GAPS, params, budget)
    at_source = query(estate, SQL_COVERAGE_AT_SOURCE, params, budget)
    for r in rows:
        r["status"] = r.get("status") or "unknown"
        r["why"] = [g.split(":", 1)[1] for g in r.get("coverage_gaps") or [] if g.startswith("identity_auth:")]
    by_reason = Counter(w for r in rows for w in (r["why"] or ["not_evaluated"]))
    return {"template": "coverage_gaps", "title": "Identity telemetry: not covered",
            "items": sorted(rows, key=lambda r: (_CRIT.get(r.get("criticality"), 5), r["status"])),
            "by_reason": dict(by_reason), "by_label": dict(Counter(r["label"] for r in rows)),
            "queryable_at_source": sorted(at_source, key=lambda r: (_CRIT.get(r.get("criticality"), 5), r["id"])),
            "queryable_at_source_note": "Not in the SIEM, but queryable at the source system of record "
                                        "through its tool card. Not a blind spot.",
            "ru": round(budget.used, 1)}


# ---------------------------------------------------------------------------------- framework templates
def technique_tools(c: Containers, technique_key: str, *, domain: str = "attack-ent", slot: str = "current") -> dict:
    """Q1. Technique -> active tools that detect it, how to call them, and the gateway pointer.
    The MCP gateway decides permission; the card only hints."""
    b = Budget(get_config().framework_ru_budget("technique_tools"))
    ver = resolve_version(c.frameworks, domain, slot)
    tech = f"{domain}@{ver}:{technique_key}"
    edges = list(out_edges(c.tools, [tech], ["detected_by"], as_of=now_iso(), bands=list(BANDS), budget=b))
    cards = read_vertices(c.tools, [(e["dst"], e["dst_pk"]) for e in edges], b)
    out = []
    for e in edges:
        t = cards.get(e["dst"], {})
        if t.get("status") != "active":
            continue
        out.append({"tool": t.get("tool_name"), "card": t.get("id"), "server": t.get("mcp_server"),
                    "how": (e.get("props") or {}).get("how"), "call_template": t.get("call_template"),
                    "requires_approval_hint": t.get("requires_approval_hint"), "gateway_tool_ref": t.get("gateway_tool_ref")})
    return {"template": "technique_tools", "technique": tech, "tools": out, "ru": round(b.used, 1),
            "note": "Permission and approval are decided by the MCP gateway at call time."}


def ocsf_class_fields(c: Containers, class_uid: int, *, xm: str = "xw:cosai-xm@0.6") -> dict:
    """Q2. OCSF class -> CoSAI RFC fields it can carry (T1 shortcut edges in the crosswalk partition)."""
    b = Budget(get_config().framework_ru_budget("ocsf_class_fields"))
    ver = resolve_version(c.frameworks, "ocsf")
    cls = f"ocsf@{ver}:class:{int(class_uid)}"
    rows = list(out_edges(c.frameworks, [xm], ["carries_field"], as_of=now_iso(), bands=list(BANDS), budget=b,
                          extra="AND c.src = @cls ", extra_params=[{"name": "@cls", "value": cls}]))
    return {"template": "ocsf_class_fields", "class": cls, "ru": round(b.used, 1),
            "fields": [{"field": r["dst"], "name": r.get("dst_name"), "coverage": (r.get("props") or {}).get("coverage")}
                       for r in rows]}


def d3fend_tools(c: Containers, d3_key: str, *, recorded_by_xw: str = "xw:org-d3-ocsf@1") -> dict:
    """Q3. D3FEND technique -> our tools, directly (implemented_by) or via
    artifact -> OCSF class -> tools that emit it. Union + dedup in code."""
    b = Budget(get_config().framework_ru_budget("d3fend_tools"))
    now = now_iso()
    ver = resolve_version(c.frameworks, "d3fend")
    d3 = f"d3fend@{ver}:{d3_key}"
    direct = list(out_edges(c.tools, [d3], ["implemented_by"], as_of=now, bands=list(BANDS), budget=b))
    shelf = f"d3fend@{ver}"
    # the technique and its narrower techniques (D3FEND puts artifacts on the leaves, e.g. D3-NTA's children)
    kids = [r["src"] for r in query(c.frameworks, "SELECT c.src FROM c WHERE c.doc_type = 'edge' AND "
                                    "c.label = 'subclass_of' AND c.dst = @d3", {"@d3": d3}, b, partition_key=shelf)]
    arts = list(out_edges(c.frameworks, [shelf], ["acts_on"], as_of=now, bands=list(BANDS), budget=b,
                          extra="AND ARRAY_CONTAINS(@d3s, c.src) ",
                          extra_params=[{"name": "@d3s", "value": [d3] + kids}]))
    arts = list({a["dst"]: a for a in arts}.values())
    classes = list(out_edges(c.frameworks, [recorded_by_xw], ["recorded_by"], as_of=now, bands=list(BANDS), budget=b,
                             extra="AND ARRAY_CONTAINS(@arts, c.src) ",
                             extra_params=[{"name": "@arts", "value": [a["dst"] for a in arts]}])) if arts else []
    via = list(out_edges(c.tools, [x["dst"] for x in classes], ["emitted_by_tool"], as_of=now, bands=list(BANDS),
                         budget=b)) if classes else []
    seen, out = set(), []
    for e, how in [(e, "direct") for e in direct] + [(e, "via_artifact") for e in via]:
        if e["dst"] not in seen:
            seen.add(e["dst"])
            out.append({"tool": e["dst"], "tool_pk": e["dst_pk"], "name": e.get("dst_name"), "how": how})
    return {"template": "d3fend_tools", "technique": d3, "artifacts": [a["dst"] for a in arts], "tools": out,
            "ru": round(b.used, 1)}


def atlas_detections(c: Containers, atlas_key: str, *, ad: str = "xw:cosai-ad@0.6", rfc: str = "cosai-rfc@0.6",
                     atlas_version: str = "v2026.08") -> dict:
    """Q4. ATLAS technique -> CoSAI corpus attacks -> correlation patterns -> fields they need.
    Three single-partition queries. The AD crosswalk is pinned to ATLAS v2026.08 (exception E1)."""
    b = Budget(get_config().framework_ru_budget("atlas_detections"))
    now = now_iso()
    tech = f"atlas@{atlas_version}:{atlas_key}"
    sql = ("SELECT c.src, c.dst, c.dst_name FROM c WHERE c.doc_type = 'edge' AND c.label = @label "
           "AND ARRAY_CONTAINS(@srcs, c.src) AND c.valid_to > @now")
    attacks = [r["src"] for r in query(c.frameworks, "SELECT c.src FROM c WHERE c.doc_type = 'edge' AND "
                                       "c.label = 'tagged_on' AND c.dst = @t AND c.valid_to > @now",
                                       {"@t": tech, "@now": now}, b, partition_key=ad)]
    pats = query(c.frameworks, sql, {"@label": "caught_by", "@srcs": attacks, "@now": now}, b, partition_key=rfc) if attacks else []
    fields = query(c.frameworks, sql, {"@label": "pattern_requires", "@srcs": sorted({p["dst"] for p in pats}),
                                       "@now": now}, b, partition_key=rfc) if pats else []
    return {"template": "atlas_detections", "technique": tech, "corpus_attacks": sorted(set(attacks)),
            "patterns": sorted({p["dst"] for p in pats}), "fields": sorted({f["dst"] for f in fields}),
            "ru": round(b.used, 1)}


def must_gaps(c: Containers, *, publication: str = "ocsf", xm: str = "xw:cosai-xm@0.6") -> dict:
    """Q5. MUST fields a publication can't carry, and the asks that would fix them."""
    b = Budget(get_config().framework_ru_budget("must_gaps"))
    now = now_iso()
    rows = query(c.frameworks, "SELECT c.id, c.key, c.gap FROM c WHERE c.doc_type = 'vertex' AND "
                 "c.label = 'Correspondence' AND c.publication = @pub AND c.coverage = 'none' "
                 "AND c.field_tier = 'MUST'", {"@pub": publication}, b, partition_key=xm)
    asks = query(c.frameworks, "SELECT c.src, c.dst FROM c WHERE c.doc_type = 'edge' AND c.label = 'closed_by' "
                 "AND ARRAY_CONTAINS(@ids, c.src) AND c.valid_to > @now",
                 {"@ids": [r["id"] for r in rows], "@now": now}, b, partition_key=xm) if rows else []
    by = defaultdict(list)
    for a in asks:
        by[a["src"]].append(a["dst"])
    return {"template": "must_gaps", "publication": publication, "ru": round(b.used, 1),
            "gaps": [{"correspondence": r["id"], "field": r.get("key"), "gap": r.get("gap"), "asks": by.get(r["id"], [])}
                     for r in rows]}


def framework_status(c: Containers, framework: str) -> dict:
    """Q6. What is current and previous for a framework, and is each shelf locked?"""
    b = Budget(get_config().framework_ru_budget("framework_status"))
    p = c.frameworks.read_item(item=f"fw:{framework}", partition_key="registry")
    keys = [("_shelf", f"{framework}@{p[s]}") for s in ("current", "previous") if p.get(s)]
    got = {}
    for i, pk in keys:
        try:
            d = c.frameworks.read_item(item=i, partition_key=pk)
        except Exception:  # noqa: BLE001 - a missing manifest is reported, not raised
            got[pk] = {"missing": True}
            continue
        got[pk] = {"locked": d.get("locked"), "manifest_sha256": d.get("manifest_sha256"),
                   "items": d.get("item_count"), "edges": d.get("edge_count")}
    return {"template": "framework_status", "framework": framework, "current": p.get("current"),
            "previous": p.get("previous"), "pinned_live": p.get("pinned_shelves") or [], "shelves": got}
