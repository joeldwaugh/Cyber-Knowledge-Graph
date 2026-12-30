"""Which loader builds which shelf, and the order the CLI runs them in."""
from __future__ import annotations

from typing import Callable

import yaml

from . import atlas, attack, cosai, d3fend, nist, ocsf, otel
from .base import LOCK, LoadResult

LOADERS: dict[str, Callable[[str], LoadResult]] = {
    "attack-ent": attack.load, "attack-ics": attack.load, "attack-mob": attack.load,
    "atlas": atlas.load, "d3fend": d3fend.load, "ocsf": ocsf.load, "nist80053": nist.load,
    "otel-semconv": otel.load, "otel-genai": otel.load, "cosai-rfc": cosai.load,
}
# shelves produced as a side effect of another loader (not loaded on their own)
PRODUCED_BY = {"cosai-riskmap@37e7bed": "cosai-rfc@0.6"}


def shelves() -> list[str]:
    return list(yaml.safe_load(LOCK.read_text())["shelves"].keys())


def load(shelf: str) -> LoadResult:
    if shelf in PRODUCED_BY:
        r = load(PRODUCED_BY[shelf])
        return LoadResult({shelf: r.parts[shelf]}, r.info, {shelf: r.meta[shelf]})
    fw = shelf.split("@", 1)[0]
    if fw not in LOADERS:
        raise KeyError(f"no loader for {shelf}")
    return LOADERS[fw](shelf)
