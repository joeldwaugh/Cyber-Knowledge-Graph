"""Central configuration for query caps, tuning values and confidence weights.

Every cap and tuning number in the package has a built-in **default** here. Operators can change
the defaults, and evaluators can sweep them, without editing code:

1. built-in defaults (this file, same values the code used before);
2. a YAML (or JSON) config file: `ATLAS_CONFIG=<path>`, else `config/atlas.yaml` in the working
   directory if it exists;
3. environment variables (`ATLAS_MAX_HOPS`, `ATLAS_CEILING_MAX_HOPS`, ...);
4. runtime overrides passed in code (`get_config(overrides={...})`, `Limits(...)`, MCP arguments).

Later layers win.

Two kinds of setting:
- **Tunable defaults** (`defaults`): what a query uses when the caller does not ask for a value.
- **Hard ceilings** (`ceilings`): the most a caller may ask for. In **production** mode (the default)
  every request is clamped to the ceilings. In **eval** mode (`mode: eval`, for proofing and
  evaluation runs) the production ceilings are not applied, so testers can sweep `max_hops` like a
  temperature setting, including above 6. Eval mode still applies its own, much higher
  `eval_ceilings` as a safety stop against runaway cost. Eval mode is never the default.

Fixed service limits (for example the 100-operation Cosmos transactional batch) are not tuning and
stay in code.
"""
from __future__ import annotations

import copy
import json
import os
import pathlib
import threading
from dataclasses import dataclass, field
from typing import Any, Mapping

import yaml

MODES = ("production", "eval")

LIMIT_KEYS = ("max_hops", "max_visits", "max_fanout", "ru_budget", "time_limit_s")
# Lowest sensible value for each limit (a request below it is raised to it).
FLOORS = {"max_hops": 1, "max_visits": 1, "max_fanout": 1, "ru_budget": 10.0, "time_limit_s": 0.5}
INT_KEYS = {"max_hops", "max_visits", "max_fanout", "max_rows"}

BUILTIN: dict[str, Any] = {
    "mode": "production",
    "defaults": {
        "max_hops": 4,
        "max_visits": 300,
        "max_fanout": 200,
        "ru_budget": 3000.0,
        "time_limit_s": 10.0,
        "max_rows": 200,            # rows per result list returned by the MCP server
        "pointer_ttl_s": 60.0,      # cache time for framework registry pointers
    },
    "ceilings": {                   # production hard ceilings
        "max_hops": 6,
        "max_visits": 5000,
        "max_fanout": 5000,
        "ru_budget": 20000.0,
        "time_limit_s": 30.0,
        "max_rows": 1000,
    },
    "eval_ceilings": {              # safety stop in eval mode only
        "max_hops": 12,
        "max_visits": 100000,
        "max_fanout": 100000,
        "ru_budget": 200000.0,
        "time_limit_s": 300.0,
        "max_rows": 10000,
    },
    # Per-template starting values. Anything not listed comes from "defaults".
    "templates": {
        "blast_radius": {},
        "exposure": {"max_hops": 2, "max_visits": 5000, "max_fanout": 5000, "ru_budget": 8000.0,
                     "expand_hubs": True},
        "change_review": {"max_hops": 5, "max_visits": 500, "ru_budget": 6000.0, "hard_max_hops": 3},
        "identity_reach": {"max_hops": 3, "max_visits": 300, "ru_budget": 4000.0, "group_max_hops": 4},
        "coverage_gaps": {"ru_budget": 2000.0},
    },
    # RU budget for the framework question templates (fixed queries, no caller override).
    "framework_ru_budget": {
        "technique_tools": 200.0, "ocsf_class_fields": 200.0, "d3fend_tools": 400.0,
        "atlas_detections": 400.0, "must_gaps": 400.0, "framework_status": 50.0,
    },
    "store": {"frontier_chunk": 50, "read_chunk": 100},
    # Gateway public keys for signed audit references. Paths only; never a private key.
    "gateway": {
        "audit_keys_file": "",
        "public_key_path": "",
        "issuer": "",
    },
    "confidence": {
        "match_factor": {"strong_key": 1.0, "manual": 1.0, "composite": 0.85, "weak": 0.6},
        "unknown_match_factor": 0.6,
        "conflict_penalty": 0.15,
        "owner_confirm_days": 180,
        "band_high": 0.80, "band_medium": 0.50, "band_low": 0.20,
    },
}

_TEMPLATE_EXTRA = {"hard_max_hops", "group_max_hops", "expand_hubs"}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    mode: str
    data: dict = field(repr=False)
    sources: tuple[str, ...] = ()

    # ---- limits -------------------------------------------------------------------------------
    def ceiling(self, key: str) -> float:
        table = self.data["eval_ceilings"] if self.mode == "eval" else self.data["ceilings"]
        return table[key]

    def clamp_value(self, key: str, value):
        v = max(FLOORS.get(key, 1), min(value, self.ceiling(key)))
        return int(v) if key in INT_KEYS else float(v)

    def defaults_for(self, template: str | None = None) -> dict:
        d = {k: self.data["defaults"][k] for k in LIMIT_KEYS}
        if template:
            d.update({k: v for k, v in self.data["templates"].get(template, {}).items()})
        return d

    def template_value(self, template: str, key: str):
        return self.data["templates"][template][key]

    @property
    def defaults(self) -> dict:
        return self.data["defaults"]

    @property
    def confidence(self) -> dict:
        return self.data["confidence"]

    @property
    def store(self) -> dict:
        return self.data["store"]

    def framework_ru_budget(self, template: str) -> float:
        return float(self.data["framework_ru_budget"][template])

    def to_dict(self) -> dict:
        return copy.deepcopy(self.data)


def _merge(base: dict, over: Mapping, path: str = "") -> None:
    for k, v in over.items():
        where = f"{path}.{k}" if path else str(k)
        if k not in base:
            raise ConfigError(f"unknown setting {where!r}")
        if isinstance(base[k], dict):
            if not isinstance(v, Mapping):
                raise ConfigError(f"{where} must be a mapping")
            _merge(base[k], v, where)
        else:
            base[k] = _coerce(base[k], v, where)


def _coerce(default, value, where: str):
    if isinstance(default, bool):
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.lower() in ("true", "false", "1", "0", "yes", "no"):
            return value.lower() in ("true", "1", "yes")
        raise ConfigError(f"{where} must be true or false, got {value!r}")
    if isinstance(default, (int, float)):
        try:
            num = float(value)
        except (TypeError, ValueError):
            raise ConfigError(f"{where} must be a number, got {value!r}") from None
        if num <= 0 and where.split(".")[-1] not in ("conflict_penalty",):
            raise ConfigError(f"{where} must be positive, got {value!r}")
        return int(num) if isinstance(default, int) and not isinstance(default, bool) else num
    return str(value)


# Environment variable -> setting path. ATLAS_MODE, ATLAS_<KEY>, ATLAS_CEILING_<KEY>,
# ATLAS_EVAL_CEILING_<KEY>, plus a few named ones.
def _env_map() -> dict[str, tuple[str, ...]]:
    m = {"ATLAS_MODE": ("mode",), "ATLAS_POINTER_TTL_S": ("defaults", "pointer_ttl_s"),
         "ATLAS_FRONTIER_CHUNK": ("store", "frontier_chunk"), "ATLAS_READ_CHUNK": ("store", "read_chunk"),
         "ATLAS_CONFLICT_PENALTY": ("confidence", "conflict_penalty"),
         "ATLAS_OWNER_CONFIRM_DAYS": ("confidence", "owner_confirm_days"),
         "ATLAS_BAND_HIGH": ("confidence", "band_high"), "ATLAS_BAND_MEDIUM": ("confidence", "band_medium"),
         "ATLAS_BAND_LOW": ("confidence", "band_low"),
         "ATLAS_GATEWAY_AUDIT_KEYS_FILE": ("gateway", "audit_keys_file"),
         "ATLAS_GATEWAY_PUBLIC_KEY_PATH": ("gateway", "public_key_path"),
         "ATLAS_GATEWAY_ISSUER": ("gateway", "issuer")}
    for k in (*LIMIT_KEYS, "max_rows"):
        m[f"ATLAS_{k.upper()}"] = ("defaults", k)
        m[f"ATLAS_CEILING_{k.upper()}"] = ("ceilings", k)
        m[f"ATLAS_EVAL_CEILING_{k.upper()}"] = ("eval_ceilings", k)
    for t, vals in BUILTIN["templates"].items():
        for k in (*LIMIT_KEYS, *_TEMPLATE_EXTRA):
            m[f"ATLAS_TEMPLATE_{t.upper()}_{k.upper()}"] = ("templates", t, k)
    for t in BUILTIN["framework_ru_budget"]:
        m[f"ATLAS_FRAMEWORK_RU_{t.upper()}"] = ("framework_ru_budget", t)
    for r in BUILTIN["confidence"]["match_factor"]:
        m[f"ATLAS_MATCH_FACTOR_{r.upper()}"] = ("confidence", "match_factor", r)
    return m


ENV_VARS = _env_map()


def _set_path(d: dict, path: tuple[str, ...], value) -> None:
    node = d
    for p in path[:-1]:
        node = node.setdefault(p, {})
    node[path[-1]] = value


def _read_file(path: pathlib.Path) -> dict:
    text = path.read_text()
    doc = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    if doc is None:
        return {}
    if not isinstance(doc, Mapping):
        raise ConfigError(f"{path}: top level must be a mapping")
    return dict(doc)


def load_config(*, path: str | os.PathLike | None = None, environ: Mapping[str, str] | None = None,
                overrides: Mapping | None = None, mode: str | None = None) -> Config:
    """Build a Config from built-in defaults, file, environment and runtime overrides."""
    env = os.environ if environ is None else environ
    data = copy.deepcopy(BUILTIN)
    sources = ["built-in"]
    explicit = path or env.get("ATLAS_CONFIG")
    if explicit:
        p = pathlib.Path(explicit)
        if not p.is_file():
            raise ConfigError(f"config file not found: {p}")
    else:
        p = pathlib.Path("config") / "atlas.yaml"
        p = p if p.is_file() else None
    if p:
        _merge(data, _read_file(p))
        sources.append(str(p))
    from_env: dict = {}
    for var, target in ENV_VARS.items():
        if var in env and env[var] != "":
            _set_path(from_env, target, env[var])
    if from_env:
        _merge(data, from_env)
        sources.append("environment")
    if overrides:
        _merge(data, overrides)
        sources.append("runtime")
    if mode:
        data["mode"] = mode
    if data["mode"] not in MODES:
        raise ConfigError(f"mode must be one of {MODES}, got {data['mode']!r}")
    c = data["confidence"]
    if not (1 >= c["band_high"] >= c["band_medium"] >= c["band_low"] >= 0):
        raise ConfigError("confidence bands must satisfy 1 >= band_high >= band_medium >= band_low >= 0")
    return Config(mode=data["mode"], data=data, sources=tuple(sources))


_lock = threading.Lock()
_current: Config | None = None
_runtime: dict = {}


def get_config(overrides: Mapping | None = None, *, mode: str | None = None) -> Config:
    """The active configuration. With overrides or mode, returns a new Config without changing
    the active one (use it for one call or one sweep point)."""
    global _current
    if overrides or mode:
        return load_config(overrides=_deep_merge_plain(_runtime, overrides or {}), mode=mode)
    with _lock:
        if _current is None:
            _current = load_config(overrides=_runtime or None)
        return _current


def configure(overrides: Mapping | None = None, *, reset: bool = False) -> Config:
    """Set runtime overrides for this process (merged over file and environment), or reset them."""
    global _current, _runtime
    with _lock:
        _runtime = {} if reset else _deep_merge_plain(_runtime, overrides or {})
        _current = None
    return get_config()


def _deep_merge_plain(a: Mapping, b: Mapping) -> dict:
    out = copy.deepcopy(dict(a))
    for k, v in b.items():
        if isinstance(v, Mapping) and isinstance(out.get(k), Mapping):
            out[k] = _deep_merge_plain(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def reload_config() -> None:
    """Forget the cached configuration so file and environment changes are read again."""
    global _current
    with _lock:
        _current = None


def main(argv=None) -> int:
    """Print the effective configuration (after file, environment and mode) as YAML."""
    import argparse
    ap = argparse.ArgumentParser(prog="python -m atlas_kg.config", description=main.__doc__)
    ap.add_argument("--config", help="config file (default: ATLAS_CONFIG or config/atlas.yaml)")
    ap.add_argument("--mode", choices=MODES, help="override the mode for this printout")
    a = ap.parse_args(argv)
    try:
        cfg = load_config(path=a.config, mode=a.mode)
    except ConfigError as e:
        print(f"config error: {e}")
        return 2
    print(f"# sources: {', '.join(cfg.sources)}; mode: {cfg.mode}")
    print(yaml.safe_dump(cfg.to_dict(), sort_keys=False), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
