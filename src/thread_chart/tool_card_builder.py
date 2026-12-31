"""Build and validate tool cards (tier T2) from a human-friendly YAML or JSON file.

A tool card file describes one card and the framework items it links to. This module fills in the
fixed envelope fields (partition key, schema version, edge ids, valid time), checks the result
against the LinkML-generated JSON Schema and the schema rules (including the no-secrets check),
and, when the public framework files have been downloaded, checks that every linked framework id
exists on its pinned shelf.

Commands (also available as `python tools/build_tool_card.py`):

  atlas-tool-card init [--out card.yaml] [--id tool:example:x] [--domain identity]
  atlas-tool-card compile card.yaml [--out cards.json]
  atlas-tool-card validate card.yaml [more files ...] [--shelves auto|require|skip] [--strict]

See docs/TOOL-CARD-AUTHORING.md.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import pathlib
import sys
from dataclasses import dataclass, field
from typing import Any

import yaml

from . import SCHEMA_VERSION
from .ids import OPEN, edge_id
from .schema_rules import SchemaViolation, edge_rules, validate_doc

LINK_LABELS = ("emits", "tool_detects", "tool_implements", "covers")
NOTICE = "Tool card documents compiled by atlas-tool-card. Review before loading."

# Friendly link keys -> edge labels
_LABEL_ALIASES = {"detects": "tool_detects", "implements": "tool_implements"}

# Framework namespace -> expected vertex label, used when the author leaves target_label out.
_NS_LABEL = {"attack-ent": "AttackTechnique", "attack-ics": "AttackTechnique", "attack-mob": "AttackTechnique",
             "atlas": "AtlasTechnique", "d3fend": "D3Technique", "ocsf": "OcsfClass"}

CARD_FIELDS_HELP = {
    "id": "Card id, tool:<name>. Required.",
    "domain": "Partition group, lower case: tools:<domain>. Required unless pk is given.",
}


class CardError(ValueError):
    pass


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    documents: list[dict] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


STARTER = """# Tool card starter. Lines starting with # are notes; see docs/TOOL-CARD-AUTHORING.md.
card:
  id: {id}                 # tool:<name>, lower case, no spaces
  domain: {domain}                  # partition: tools:<domain> (e.g. identity, endpoint, network, cloud)
  tool_name: example.query          # the tool name as the MCP server exposes it
  status: candidate                 # candidate | active | deprecated | retired
  card_kind: data_source            # data_source | gateway | pipeline | action
  answers:                          # plain questions this tool can answer
    - which events happened for a user in a time window
  call_template: '{{"query": "<fill in>"}}'   # JSON string; never credentials
  gateway_tool_ref: null            # pointer to the MCP gateway entry; null until registered
  requires_approval_hint: false     # a hint only; the MCP gateway decides
  license_required: ""              # public product fact
  retention_native: ""              # public product fact
  normalization: native             # native | asim | ocsf
  ocsf_targets: []                  # OCSF class UIDs this tool's data maps to
  facts_checked_at: "{today}"
  # facts_source: https://example.com/docs   # URL of the public page the facts came from
  valid_from: "{today}"

# Links from the card to framework items. Use the full id <shelf>:<key>.
links:
  - label: emits                    # emits -> OCSF class or RFC field
    target: ocsf@1.9.0:class:3002
  - label: tool_detects             # tool_detects -> ATT&CK or ATLAS technique
    target: attack-ent@v20.0:T1078
    how: sign-in events             # optional note stored on the edge
  - label: tool_implements          # tool_implements -> D3FEND technique
    target: d3fend@1.6.0:D3-NTA
"""


def starter(card_id: str = "tool:example:my-tool", domain: str = "identity") -> str:
    return STARTER.format(id=card_id, domain=domain, today=dt.date.today().isoformat())


def load_file(path: str | pathlib.Path) -> Any:
    p = pathlib.Path(path)
    text = p.read_text()
    try:
        return json.loads(text) if p.suffix.lower() == ".json" else yaml.safe_load(text)
    except (yaml.YAMLError, json.JSONDecodeError) as e:
        raise CardError(f"{p}: cannot parse: {e}") from None


def _date(v) -> str:
    if isinstance(v, (dt.date, dt.datetime)):
        return v.isoformat()[:10] if isinstance(v, dt.date) and not isinstance(v, dt.datetime) else v.isoformat()
    return v


def _infer_label(target: str, label: str) -> str | None:
    shelf = target.split(":", 1)[0]
    ns = shelf.split("@", 1)[0]
    if label == "emits":
        if ":class:" in target:
            return "OcsfClass"
        if ":field:" in target:
            return "RfcField"
    if ns == "d3fend" and ":D3-" not in target and label == "tool_implements":
        return "D3Technique"
    return _NS_LABEL.get(ns)


def _envelope_card(card: dict) -> dict:
    c = {k: _date(v) for k, v in card.items()}
    if "id" not in c:
        raise CardError("card.id is required")
    domain = c.pop("domain", None)
    if "pk" not in c:
        if not domain:
            raise CardError(f"{c['id']}: card.domain (or pk) is required")
        c["pk"] = f"tools:{domain}"
    c.setdefault("name", c.get("tool_name") or c["id"])
    c.setdefault("key", str(c["id"]).split(":", 1)[-1])
    c.setdefault("status", "candidate")
    c.setdefault("valid_from", dt.date.today().isoformat())
    c.setdefault("valid_to", OPEN)
    c.setdefault("confidence", 1.0)
    c.setdefault("confidence_band", "high")
    c.setdefault("confidence_model", "card-review@1.0")
    return {"id": c["id"], "pk": c["pk"], "doc_type": "vertex", "label": "Tool", "schema_version": SCHEMA_VERSION,
            "tier": "T2", **{k: v for k, v in c.items() if k not in ("id", "pk")}}


def _link_edge(card: dict, link: dict, i: int) -> dict:
    if not isinstance(link, dict):
        raise CardError(f"{card['id']}: links[{i}] must be a mapping")
    label = _LABEL_ALIASES.get(link.get("label"), link.get("label"))
    if label not in LINK_LABELS:
        raise CardError(f"{card['id']}: links[{i}] label {link.get('label')!r} is not one of {', '.join(LINK_LABELS)}")
    target = link.get("target") or link.get("to")
    if not target or not isinstance(target, str):
        raise CardError(f"{card['id']}: links[{i}] needs a target id")
    dst_label = link.get("target_label") or _infer_label(target, label)
    vf = _date(link.get("valid_from") or card.get("valid_from") or "2026-01-01")
    props = dict(link.get("props") or {})
    for k in ("how", "query_ref", "uid"):
        if k in link:
            props[k] = link[k]
    e = {"id": edge_id(label, card["id"], target, vf), "pk": card["pk"], "doc_type": "edge", "label": label,
         "schema_version": SCHEMA_VERSION, "src": card["id"], "src_pk": card["pk"], "dst": target,
         "dst_pk": link.get("target_pk") or target.split(":", 1)[0], "dst_label": dst_label, "dst_name": target,
         "dst_container": link.get("target_container") or "frameworks", "derived": False, "owner_tier": "T2",
         "valid_from": vf, "valid_to": _date(link.get("valid_to") or OPEN), "confidence": 1.0,
         "confidence_band": "high", "authority": link.get("authority", "org_overlay")}
    if props:
        e["props"] = props
    return e


def _is_compiled(doc: Any) -> bool:
    return isinstance(doc, dict) and "documents" in doc


def compile_card(src: Any) -> list[dict]:
    """Turn an authoring document (or a compiled {"documents": [...]} file) into graph documents."""
    if _is_compiled(src):
        return [copy.deepcopy(d) for d in src["documents"]]
    if isinstance(src, list):   # a list of authoring cards or of compiled documents
        out: list[dict] = []
        for item in src:
            out += compile_card(item)
        return out
    if not isinstance(src, dict):
        raise CardError("the file must hold a mapping with 'card:' (or a compiled 'documents:' list)")
    if "doc_type" in src:       # one compiled document
        return [copy.deepcopy(src)]
    cards = src.get("cards")
    if cards is None:
        if "card" not in src:
            raise CardError("missing 'card:' section")
        cards = [{"card": src["card"], "links": src.get("links") or []}]
    docs: list[dict] = []
    for entry in cards:
        if "card" not in entry:
            raise CardError("each entry under 'cards:' needs a 'card:' section")
        card = _envelope_card(dict(entry["card"]))
        docs.append(card)
        for i, link in enumerate(entry.get("links") or []):
            docs.append(_link_edge(card, link, i))
    unknown = set(src) - {"card", "links", "cards"}
    if unknown:
        raise CardError(f"unknown top-level keys: {', '.join(sorted(unknown))}")
    return docs


def base_pin_drift():
    from .loaders.base import PinDrift
    return PinDrift


def shelf_provenance(shelf: str) -> str:
    """Short provenance for a checked shelf: pinned file hashes and when they were recorded."""
    from .loaders.base import FETCHED
    try:
        rec = json.loads(FETCHED.read_text()).get(shelf, {})
    except (OSError, ValueError):
        rec = {}
    if not rec:
        return "no record in sources/fetched.lock.json"
    parts = [f"{n} sha256 {v.get('sha256', '')[:12]}" for n, v in sorted(rec.items())]
    when = sorted({v.get("fetched_at", "")[:10] for v in rec.values() if v.get("fetched_at")})
    return ", ".join(parts) + (f"; hash recorded {', '.join(when)}" if when else "")


# ------------------------------------------------------------------------------ shelf checks
class ShelfIndex:
    """Ids per pinned shelf, loaded lazily from the downloaded public framework files."""

    def __init__(self, mode: str = "auto"):
        self.mode = mode
        self._ids: dict[str, set[str] | None] = {}
        self._why: dict[str, str] = {}

    def pinned(self) -> set[str]:
        from .loaders.base import LOCK
        return set(yaml.safe_load(LOCK.read_text())["shelves"].keys())

    def ids(self, shelf: str) -> set[str] | None:
        if shelf in self._ids:
            return self._ids[shelf]
        ids: set[str] | None = None
        try:
            from .loaders import registry
            r = registry.load(shelf)
            ids = {d["id"] for d in r.parts.get(shelf, []) if d.get("doc_type") == "vertex"}
        except FileNotFoundError:
            self._why[shelf] = "framework files not downloaded (run tools/fetch_sources.py)"
        except base_pin_drift() as e:
            self._why[shelf] = (f"pin drift: {e}. The downloaded file differs from sources/fetched.lock.json, "
                                "so it was not used; review the change before accepting it")
        except Exception as e:  # noqa: BLE001 - report, never crash the author
            self._why[shelf] = f"{type(e).__name__}: {e}"
        self._ids[shelf] = ids
        return ids

    def why(self, shelf: str) -> str:
        return self._why.get(shelf, "unavailable")


def _check_shelves(docs: list[dict], rep: Report, mode: str) -> None:
    if mode == "skip":
        rep.notes.append("shelf check skipped (--shelves skip)")
        return
    idx = ShelfIndex(mode)
    pinned = idx.pinned()
    unchecked: dict[str, int] = {}
    checked: dict[str, int] = {}
    for d in docs:
        if d.get("doc_type") != "edge" or d.get("dst_container", "frameworks") != "frameworks":
            continue
        dst = d["dst"]
        shelf = dst.split(":", 1)[0]
        if "@" not in shelf:
            rep.warnings.append(f"{d['id']}: target {dst} is not a <shelf>:<key> framework id; shelf not checked")
            continue
        if shelf not in pinned:
            rep.errors.append(f"{d['id']}: target {dst} uses shelf {shelf}, which is not a pinned shelf")
            continue
        ids = idx.ids(shelf)
        if ids is None:
            unchecked[shelf] = unchecked.get(shelf, 0) + 1
        else:
            checked[shelf] = checked.get(shelf, 0) + 1
        if ids is not None and dst not in ids:
            rep.errors.append(f"{d['id']}: target {dst} does not exist on pinned shelf {shelf}")
    if checked and mode != "skip":
        today = dt.date.today().isoformat()
        for shelf, n in sorted(checked.items()):
            rep.notes.append(f"shelf {shelf}: {n} link(s) checked against pinned files "
                             f"({shelf_provenance(shelf)}); validated as of {today}")
    for shelf, n in sorted(unchecked.items()):
        msg = f"shelf {shelf} not checked for {n} link(s): {idx.why(shelf)}"
        (rep.errors if mode == "require" else rep.warnings).append(msg)


def validate_documents(docs: list[dict], *, shelves: str = "auto") -> Report:
    rep = Report(documents=docs)
    cards = {d.get("id") for d in docs if d.get("doc_type") == "vertex"}
    seen: set[str] = set()
    for d in docs:
        if not isinstance(d, dict):
            rep.errors.append("a document is not a mapping")
            continue
        i = d.get("id")
        if i in seen:
            rep.errors.append(f"{i}: duplicate id")
        seen.add(i)
        try:
            validate_doc(d)
        except SchemaViolation as e:
            rep.errors.append(str(e))
        except Exception as e:  # noqa: BLE001
            rep.errors.append(f"{i}: {type(e).__name__}: {e}")
        if d.get("doc_type") == "vertex" and d.get("label") not in ("Tool", "SystemOfRecord"):
            rep.errors.append(f"{i}: a tool card file may only hold Tool cards, not {d.get('label')}")
        if d.get("doc_type") == "edge":
            if d.get("src") not in cards:
                rep.errors.append(f"{i}: edge starts at {d.get('src')}, which is not a card in this file")
            r = edge_rules().get(d.get("label"))
            if r and r.owner_tier != "T2":
                rep.errors.append(f"{i}: edge label {d.get('label')} is not a tool-card (T2) edge")
    _check_shelves([d for d in docs if isinstance(d, dict)], rep, shelves)
    for d in docs:
        if isinstance(d, dict) and d.get("label") == "Tool" and not d.get("answers"):
            rep.warnings.append(f"{d.get('id')}: no 'answers'; agents use answers to pick a tool")
    return rep


def check_file(path: str | pathlib.Path, *, shelves: str = "auto") -> Report:
    try:
        docs = compile_card(load_file(path))
    except CardError as e:
        return Report(errors=[f"{path}: {e}"])
    except OSError as e:
        return Report(errors=[f"{path}: {e.strerror}"])
    return validate_documents(docs, shelves=shelves)


# ------------------------------------------------------------------------------ CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="atlas-tool-card", description="Build and validate Chartthread tool cards.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init", help="write a starter YAML card")
    p_init.add_argument("--out", help="file to write (default: stdout)")
    p_init.add_argument("--id", default="tool:example:my-tool")
    p_init.add_argument("--domain", default="identity")
    p_init.add_argument("--force", action="store_true", help="overwrite an existing file")
    p_comp = sub.add_parser("compile", help="compile YAML/JSON into schema-compliant tool card JSON")
    p_comp.add_argument("file")
    p_comp.add_argument("--out", help="file to write (default: stdout)")
    p_comp.add_argument("--shelves", choices=["auto", "require", "skip"], default="auto")
    p_comp.add_argument("--no-validate", action="store_true", help="write output even if validation fails")
    p_val = sub.add_parser("validate", help="validate authoring or compiled tool card files")
    p_val.add_argument("files", nargs="+")
    p_val.add_argument("--shelves", choices=["auto", "require", "skip"], default="auto",
                       help="auto: check pinned shelves when downloaded, warn otherwise (default); "
                            "require: fail if they are not downloaded; skip: do not check")
    p_val.add_argument("--strict", action="store_true", help="treat warnings as failures")
    a = ap.parse_args(argv)

    if a.cmd == "init":
        text = starter(a.id, a.domain)
        if not a.out:
            sys.stdout.write(text)
            return 0
        p = pathlib.Path(a.out)
        if p.exists() and not a.force:
            print(f"{p} exists; use --force to overwrite", file=sys.stderr)
            return 2
        p.write_text(text)
        print(f"wrote {p}")
        return 0

    files = [a.file] if a.cmd == "compile" else a.files
    failed = False
    for f in files:
        rep = check_file(f, shelves=a.shelves)
        for w in rep.warnings:
            print(f"warning: {w}", file=sys.stderr)
        for n in rep.notes:
            print(f"note: {n}", file=sys.stderr)
        for e in rep.errors:
            print(f"error: {e}", file=sys.stderr)
        bad = bool(rep.errors) or (getattr(a, "strict", False) and bool(rep.warnings))
        if a.cmd == "compile":
            if bad and not a.no_validate:
                print(f"{f}: not compiled ({len(rep.errors)} errors)", file=sys.stderr)
                return 1
            out = json.dumps({"_notice": NOTICE, "documents": rep.documents}, indent=1) + "\n"
            if a.out:
                pathlib.Path(a.out).write_text(out)
                print(f"wrote {a.out}: {len(rep.documents)} documents", file=sys.stderr)
            else:
                sys.stdout.write(out)
        else:
            status = "FAIL" if bad else "OK"
            print(f"{status} {f}: {len(rep.documents)} documents, {len(rep.errors)} errors, "
                  f"{len(rep.warnings)} warnings")
        failed |= bad
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
