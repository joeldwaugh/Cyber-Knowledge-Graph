"""Confidence scoring for estate items and edges (DESIGN 2.9), model conf@1.0.

All weights and thresholds are PLACEHOLDERS to be tuned against an owner-checked sample so that
"high" is right about 9 times in 10. Source trust is data (SourceTrust registry
documents), not code; the dicts below only show the expected shape.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .config import get_config

MODEL = "conf@1.0"
# Weights are configurable defaults (config.py, "confidence"). These names stay for reference and
# show the built-in placeholder values.
MATCH_FACTOR = {"strong_key": 1.0, "manual": 1.0, "composite": 0.85, "weak": 0.6}
CONFLICT_PENALTY = 0.15
OWNER_CONFIRM_DAYS = 180


@dataclass(frozen=True)
class SourceTrustRule:
    source: str
    trust: float              # 0..1
    window_days: float        # refresh window
    fed_by: tuple[str, ...] = ()


@dataclass
class Sighting:
    source: str
    last_seen: str            # ISO date-time


@dataclass
class Evidence:
    sightings: list[Sighting]
    match_rule: str = "weak"
    conflicts: list[str] = field(default_factory=list)
    owner_verified_at: str | None = None
    in_cmdb: bool = True


def _days(a: str, b: str) -> float:
    def p(x):
        return datetime.fromisoformat(x.replace("Z", "+00:00")).replace(tzinfo=timezone.utc) if "T" not in x \
            else datetime.fromisoformat(x.replace("Z", "+00:00"))
    return abs((p(b) - p(a)).total_seconds()) / 86400.0


def freshness(age_days: float, window_days: float) -> float:
    """1 inside the window, then a straight line to 0 at three times the window."""
    if age_days <= window_days:
        return 1.0
    return max(0.0, 1.0 - (age_days - window_days) / (2.0 * window_days))


def _independent_groups(sources: list[str], trust: dict[str, SourceTrustRule]) -> list[set[str]]:
    """Sources linked by fed_by count once."""
    groups: list[set[str]] = []
    for s in sources:
        linked = {s} | set(trust[s].fed_by if s in trust else ())
        for g in groups:
            if g & linked or any(s in (trust[x].fed_by if x in trust else ()) for x in g):
                g |= linked
                break
        else:
            groups.append(linked)
    return groups


def score(ev: Evidence, trust: dict[str, SourceTrustRule], now: str) -> dict:
    reasons: list[str] = []
    per_source: dict[str, float] = {}
    for s in ev.sightings:
        rule = trust.get(s.source)
        if not rule:
            reasons.append(f"untrusted_source_{s.source}")
            continue
        age = _days(s.last_seen, now)
        f = freshness(age, rule.window_days)
        if f < 1.0:
            reasons.append(f"stale_{int(age)}d")
        per_source[s.source] = max(per_source.get(s.source, 0.0), rule.trust * f)
    groups = _independent_groups(sorted(per_source), trust)
    best = [max(per_source.get(x, 0.0) for x in g) for g in groups]
    doubt = 1.0
    for e in best:
        doubt *= (1.0 - e)
    combined = 1.0 - doubt if best else 0.0
    conf = get_config().confidence
    combined *= conf["match_factor"].get(ev.match_rule, conf["unknown_match_factor"])
    if ev.match_rule == "weak":
        reasons.append("weak_match")
    combined = max(0.0, combined - conf["conflict_penalty"] * len(ev.conflicts))
    reasons += [f"{c}_conflict" for c in ev.conflicts]
    n_indep = sum(1 for e in best if e > 0)
    if n_indep <= 1:
        reasons.append("single_source")
    if not ev.in_cmdb:
        reasons.append("not_in_cmdb")
    owner_ok = bool(ev.owner_verified_at and _days(ev.owner_verified_at, now) <= conf["owner_confirm_days"])
    if combined >= conf["band_high"] and (n_indep >= 2 or owner_ok):
        band = "high"
    elif combined >= conf["band_medium"]:
        band = "high" if owner_ok else "medium"   # step 6: owner confirmation lifts medium to high
    elif combined >= conf["band_low"]:
        band = "low"
    else:
        band = "unverified"
    seen = [s.last_seen for s in ev.sightings]
    return {"confidence": round(combined, 4), "confidence_band": band,
            "confidence_reasons": sorted(set(reasons)), "sources_seen": sorted(per_source),
            "corroboration": n_indep, "match_rule": ev.match_rule, "conflicts": ev.conflicts,
            "last_observed": max(seen) if seen else None, "confidence_model": MODEL}
