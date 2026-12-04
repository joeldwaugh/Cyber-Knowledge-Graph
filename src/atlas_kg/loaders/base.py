"""Shared loader plumbing: pinned-source access with hash checks, and a document builder."""
from __future__ import annotations

import hashlib
import os
import json
import pathlib
import tarfile
from dataclasses import dataclass, field

import yaml

from .. import LOADER_VERSION, SCHEMA_VERSION
from ..ids import OPEN, check_id, edge_id, fw_id, safe_key
from ..schema_rules import edge_rules, validate_doc

ROOT = pathlib.Path(os.environ.get("ATLAS_HOME") or pathlib.Path(__file__).resolve().parents[3])
CACHE = ROOT / ".cache" / "sources"
LOCK = ROOT / "sources" / "sources.lock.yaml"
FETCHED = ROOT / "sources" / "fetched.lock.json"
T0_VALID_FROM = "1970-01-01"   # T0/T1 edges are versioned by shelf, not by valid time
PUBLISHER_CONF = {"confidence": 1.0, "confidence_band": "high", "confidence_model": "publisher@1.0"}
SUMMARY_MAX = 1000   # "short text only"; full text stays with the publisher (source_uri)


class PinDrift(RuntimeError):
    pass


class KeyCollision(ValueError):
    """Two publisher objects of different kinds share a key (e.g. legacy ATT&CK mitigations)."""


@dataclass
class Source:
    shelf: str
    meta: dict
    files: dict[str, pathlib.Path]
    sha: dict[str, str]
    urls: dict[str, str]

    def path(self, name: str) -> pathlib.Path:
        return self.files[name]

    def json(self, name: str):
        return json.loads(self.files[name].read_text(encoding="utf-8"))

    def yaml(self, name: str):
        return yaml.safe_load(self.files[name].read_text(encoding="utf-8"))

    def tar_members(self, name: str, prefix_filter=None):
        """Yield (relative path, bytes) for files in a codeload tarball (top directory stripped)."""
        with tarfile.open(self.files[name], "r:gz") as t:
            for m in t.getmembers():
                if not m.isfile():
                    continue
                rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
                if prefix_filter and not prefix_filter(rel):
                    continue
                yield rel, t.extractfile(m).read()


def _sha256(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def source(shelf: str, *, verify: bool = True) -> Source:
    lock = yaml.safe_load(LOCK.read_text())["shelves"][shelf]
    fetched = json.loads(FETCHED.read_text()) if FETCHED.exists() else {}
    files, sha, urls = {}, {}, {}
    for name, url in lock["files"].items():
        cands = sorted((CACHE / shelf).glob(f"{name}.*"))
        if not cands:
            raise FileNotFoundError(f"{shelf}/{name} not downloaded; run tools/fetch_sources.py {shelf}")
        p = cands[0]
        got = _sha256(p)
        rec = (fetched.get(shelf) or {}).get(name) or {}
        if verify and rec.get("sha256") and rec["sha256"] != got:
            raise PinDrift(f"{shelf}/{name}: sha256 {got[:12]} differs from fetched.lock.json {rec['sha256'][:12]}")
        if verify and rec.get("url") and rec["url"] != url:
            raise PinDrift(f"{shelf}/{name}: lock URL changed since fetch; re-fetch and review")
        files[name], sha[name], urls[name] = p, got, url
    return Source(shelf, lock, files, sha, urls)


def clip(text: str | None) -> str | None:
    if not text:
        return None
    t = " ".join(str(text).split())
    return t if len(t) <= SUMMARY_MAX else t[: SUMMARY_MAX - 1] + "…"


@dataclass
class Builder:
    """Collects vertices and edges for one partition. Vertices are keyed by id (later facts merge),
    edges by deterministic id, so a loader can be re-run safely."""
    ns: str
    version: str
    pk: str
    tier: str = "T0"
    authority: str = "publisher"
    source_uri: str | None = None
    source_sha256: str | None = None
    vertices: dict[str, dict] = field(default_factory=dict)
    edges: dict[str, dict] = field(default_factory=dict)
    run_id: str | None = None

    @classmethod
    def for_shelf(cls, src: Source, main_file: str | None = None, **kw) -> "Builder":
        name = main_file or next(iter(src.files))
        ns, ver = src.shelf.split("@", 1)
        return cls(ns, ver, src.shelf, source_uri=src.urls[name], source_sha256=src.sha[name], **kw)

    def vid(self, key: str) -> str:
        return check_id(fw_id(self.ns, self.version, key))

    def v(self, label: str, key: str, name: str | None = None, summary: str | None = None, **fields) -> str:
        i = self.vid(key)
        if i in self.vertices and self.vertices[i]["label"] != label:
            raise KeyCollision(f"{i}: {label} collides with {self.vertices[i]['label']}")
        d = self.vertices.get(i) or {
            "id": i, "pk": self.pk, "doc_type": "vertex", "label": label, "schema_version": SCHEMA_VERSION,
            "tier": self.tier, "ns": self.ns, "fw_version": self.version, "key": safe_key(key),
            "authority": self.authority, "loader_version": LOADER_VERSION, **PUBLISHER_CONF}
        if self.tier == "T1":
            d.setdefault("valid_from", T0_VALID_FROM)
            d.setdefault("valid_to", OPEN)
        if self.source_uri:
            d["source_uri"], d["source_sha256"] = self.source_uri, self.source_sha256
        if self.run_id:
            d["generated_by"] = self.run_id
        if name:
            d["name"] = clip(name)
        if summary:
            d["summary"] = clip(summary)
        for k, val in fields.items():
            if val is not None and val != [] and val != "":
                d[k] = val
        self.vertices[i] = d
        return i

    def e(self, label: str, src: str, dst: str, dst_label: str, *, dst_pk: str | None = None, src_pk: str | None = None,
          dst_name: str | None = None, derived: bool = False, owner_tier: str | None = None,
          dst_container: str | None = None, authority: str | None = None, **props) -> str:
        r = edge_rules()[label]
        i = edge_id(label, src, dst, T0_VALID_FROM)
        d = {"id": i, "pk": src_pk or self.pk, "doc_type": "edge", "label": label, "schema_version": SCHEMA_VERSION,
             "src": src, "src_pk": src_pk or self.pk, "dst": dst, "dst_pk": dst_pk or self.pk, "dst_label": dst_label,
             "derived": derived or r.derived, "owner_tier": owner_tier or r.owner_tier or self.tier,
             "valid_from": T0_VALID_FROM, "valid_to": OPEN, "authority": authority or self.authority,
             "confidence": 1.0, "confidence_band": "high", "confidence_model": "publisher@1.0",
             "loader_version": LOADER_VERSION}
        if dst_name:
            d["dst_name"] = clip(dst_name)
        if dst_container:
            d["dst_container"] = dst_container
        if self.run_id:
            d["generated_by"] = self.run_id
        clean = {k: v for k, v in props.items() if v is not None}
        if clean:
            d["props"] = clean
        self.edges[i] = d
        return i

    def docs(self, *, validate: bool = True, drop_dangling: bool = True) -> list[dict]:
        """Fill dst_name from local vertices; drop in-shelf edges whose ends are missing."""
        out_e = []
        for e in self.edges.values():
            local_dst = e["dst_pk"] == self.pk
            if drop_dangling and ((e["src_pk"] == self.pk and e["src"] not in self.vertices and e["pk"] == self.pk
                                   and e["src"].startswith(f"{self.ns}@")) or
                                  (local_dst and e["dst"] not in self.vertices)):
                continue
            if "dst_name" not in e:
                dv = self.vertices.get(e["dst"])
                if dv and dv.get("name"):
                    e["dst_name"] = dv["name"]
            out_e.append(e)
        docs = list(self.vertices.values()) + out_e
        if validate:
            for d in docs:
                validate_doc(d)
        return docs


@dataclass
class LoadResult:
    """Documents per partition (a T0 shelf and, for some loaders, T1 crosswalk partitions)."""
    parts: dict[str, list[dict]]
    info: dict = field(default_factory=dict)
    meta: dict = field(default_factory=dict)   # per partition: publisher, released, source_format, source_uri

    def all_docs(self) -> list[dict]:
        return [d for docs in self.parts.values() for d in docs]


def result_for(src: "Source", docs: list[dict], info: dict, main_file: str | None = None) -> LoadResult:
    name = main_file or next(iter(src.files))
    return LoadResult({src.shelf: docs}, info, {src.shelf: shelf_meta(src, name)})


def shelf_meta(src: "Source", main_file: str) -> dict:
    m = src.meta
    return {"publisher": m.get("publisher"), "released": m.get("released"),
            "source_format": m.get("source_format"), "source_uri": src.urls[main_file]}


def counts(docs: list[dict]) -> dict:
    from collections import Counter
    c = Counter((d["doc_type"], d["label"]) for d in docs)
    return {f"{t}:{lbl}": n for (t, lbl), n in sorted(c.items())}
