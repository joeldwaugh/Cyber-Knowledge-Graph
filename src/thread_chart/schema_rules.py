"""Runtime view of the LinkML spec: containers, pk rules, edge rules, index paths, validation.

Reads src/thread_chart/schema_data/atlas-schema.yaml and atlas-schema.json, which
tools/gen_artifacts.py copies from schema/ and generated/ (the single source of truth is
schema/atlas-schema.yaml).
"""
from __future__ import annotations

import functools
import json
import pathlib
from dataclasses import dataclass

import yaml
from jsonschema import Draft202012Validator

from .ids import strip_system
from .schema_ids import accept_json_schema, accept_linkml_spec

DATA = pathlib.Path(__file__).parent / "schema_data"

DOC_TYPE_CLASS = {"edge": "Edge", "pointer": "FrameworkPointer", "shelf": "ShelfManifest",
                  "change_set": "ChangeSet", "approval": "Approval"}


@functools.cache
def spec() -> dict:
    return accept_linkml_spec(yaml.safe_load((DATA / "atlas-schema.yaml").read_text()))


@functools.cache
def json_schema() -> dict:
    return accept_json_schema(json.loads((DATA / "atlas-schema.json").read_text()))


def _ann(obj: dict) -> dict:
    a = obj.get("annotations") or {}
    return {k: (v.get("value") if isinstance(v, dict) else v) for k, v in a.items()}


@functools.cache
def class_info() -> dict[str, dict]:
    """Concrete class -> merged annotations (container, pk_rule, tier, classification ...)."""
    classes = spec()["classes"]

    def merged(name: str) -> dict:
        c = classes[name]
        base = merged(c["is_a"]) if c.get("is_a") else {}
        return {**base, **_ann(c)}

    return {n: {**merged(n), "abstract": bool(c.get("abstract")), "mixin": bool(c.get("mixin"))}
            for n, c in classes.items()}


def vertex_labels() -> set[str]:
    ci = class_info()

    def is_vertex(n: str) -> bool:
        c = spec()["classes"][n]
        while c.get("is_a"):
            if c["is_a"] == "Vertex":
                return True
            c = spec()["classes"][c["is_a"]]
        return False

    return {n for n, i in ci.items() if not i["abstract"] and not i["mixin"] and is_vertex(n)}


def container_of(label: str) -> str:
    return class_info().get(label, {}).get("container", "")


@dataclass(frozen=True)
class EdgeRule:
    label: str
    owner_tier: str
    container: str
    domain: frozenset[str]
    range: frozenset[str]
    derived: bool
    mirror: str | None
    mirror_dir: str | None
    mirror_container: str | None
    mirror_when: str | None


@functools.cache
def edge_rules() -> dict[str, EdgeRule]:
    out = {}
    for label, pv in spec()["enums"]["EdgeLabel"]["permissible_values"].items():
        a = _ann(pv or {})
        split = lambda s: frozenset(x.strip() for x in str(s or "*").split(","))  # noqa: E731
        out[label] = EdgeRule(label, a.get("owner_tier"), a.get("container"), split(a.get("domain")),
                              split(a.get("range")), str(a.get("derived", "false")).lower() == "true",
                              a.get("mirror"), a.get("mirror_dir"),
                              a.get("mirror_container") or a.get("container"), a.get("mirror_when"))
    return out


@functools.cache
def indexed_paths(container: str) -> list[str]:
    """Cosmos index include-paths for a container, from slots annotated indexed: true that are
    used by classes in that container (plus /props/<slot> for EdgeProps slots)."""
    s = spec()
    slots = s["slots"]
    idx = {n for n, d in slots.items() if _ann(d or {}).get("indexed") in (True, "true", "True")}
    classes = s["classes"]

    def class_slots(n: str) -> set[str]:
        c = classes[n]
        out = set(c.get("slots") or []) | set((c.get("slot_usage") or {}).keys())
        for m in c.get("mixins") or []:
            out |= class_slots(m)
        if c.get("is_a"):
            out |= class_slots(c["is_a"])
        return out

    used: set[str] = set()
    for n, info in class_info().items():
        if info.get("container") == container and not info["abstract"] and not info["mixin"]:
            used |= class_slots(n)
    # every container stores edges
    used |= class_slots("Edge")
    paths = []
    for n in sorted(idx & used):
        multi = (slots.get(n) or {}).get("multivalued")
        paths.append(f"/{n}/[]/?" if multi else f"/{n}/?")
    for n in sorted(idx & set(classes["EdgeProps"]["slots"])):
        paths.append(f"/props/{n}/?")
    return paths


@functools.cache
def _validators() -> dict[str, Draft202012Validator]:
    js = json_schema()
    out = {}
    for name in js["$defs"]:
        sub = {"$schema": js.get("$schema"), "$defs": js["$defs"], "$ref": f"#/$defs/{name}"}
        out[name] = Draft202012Validator(sub)
    return out


class SchemaViolation(ValueError):
    pass


def class_for(doc: dict) -> str:
    dt = doc.get("doc_type")
    if dt == "vertex":
        return doc.get("label")
    return DOC_TYPE_CLASS.get(dt, "")


def validate_doc(doc: dict) -> None:
    """Validate one document against the generated JSON Schema plus rule checks that JSON Schema
    can't express (edge domain/range, pk rules, no secrets). Raises SchemaViolation."""
    d = strip_system(doc)
    cls = class_for(d)
    v = _validators().get(cls)
    if v is None or cls in ("Vertex", "Document"):
        raise SchemaViolation(f"{d.get('id')}: unknown doc_type/label {d.get('doc_type')}/{d.get('label')}")
    errs = sorted(v.iter_errors(d), key=lambda e: list(e.path))
    if errs:
        e = errs[0]
        raise SchemaViolation(f"{d.get('id')} ({cls}): {'/'.join(map(str, e.path))}: {e.message[:300]}")
    info = class_info().get(cls, {})
    if d["doc_type"] == "vertex" and info.get("pk_rule") == "id" and d["pk"] != d["id"]:
        raise SchemaViolation(f"{d['id']}: estate items use pk = id")
    if d["doc_type"] == "edge":
        r = edge_rules()[d["label"]]
        if r.derived and not d.get("derived"):
            raise SchemaViolation(f"{d['id']}: label {d['label']} is derived-only")
        if d.get("dst_label") and "*" not in r.range and d["dst_label"] not in r.range:
            raise SchemaViolation(f"{d['id']}: {d['label']} may not point to {d['dst_label']}")
        if d["pk"] != d["src_pk"]:
            raise SchemaViolation(f"{d['id']}: edges are stored in the source's partition (pk = src_pk)")
        if d["label"] == "signs_in_to":
            bad = set((d.get("props") or {}).keys()) - {"sign_in_count_30d_band"}
            if bad:
                raise SchemaViolation(f"{d['id']}: signs_in_to may not carry per-event data {sorted(bad)}")
    _no_secrets(d)


_SECRET_HINTS = ("password", "secret", "token", "api_key", "apikey", "private_key", "connectionstring",
                 "accountkey=", "sharedaccesskey")


def _no_secrets(d: dict) -> None:
    """Rule check: no slot may hold a credential value. Names of kinds are allowed."""
    for k, v in d.items():
        if isinstance(v, str) and k not in ("summary", "name", "answers", "license_required"):
            low = v.lower()
            if any(h + "=" in low or h + ":" in low for h in _SECRET_HINTS):
                raise SchemaViolation(f"{d.get('id')}: field {k} looks like it holds a credential")
