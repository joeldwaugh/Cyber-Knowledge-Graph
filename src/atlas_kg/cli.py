"""atlas-load: build, check and stage public framework shelves.

  atlas-load list                               shelves in sources/sources.lock.yaml
  atlas-load build <shelf|all> [--out out/]     build + validate offline; write JSONL per partition
  atlas-load verify [--out out/]                cross-shelf reference report on built JSONL
  atlas-load stage <shelf> --staged-by <id>     write to Cosmos (locked-shelf batches) + ChangeSet
  atlas-load status <framework>                 pointer, shelves and locks (read only)
  atlas-load seed-policy --approver <id> ...    first-time registry policy (deploy step)
  atlas-load mirror [--rebuild]                 one pass of the mirror job over the change feed (or full rebuild)
  atlas-load export --out <dir> [--containers]  neutral JSONL export + manifest (snapshots, exit path)

Promotion is NOT in this tool. It happens only through the admin MCP server (atlas-admin-mcp),
behind a gateway approval card, with separation of duties enforced in code.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from collections import Counter, defaultdict

from .loaders import registry
from .loaders.base import counts


def _write(out: pathlib.Path, part: str, docs: list[dict]) -> pathlib.Path:
    out.mkdir(parents=True, exist_ok=True)
    p = out / f"{part.replace(':', '_')}.jsonl"
    with p.open("w", encoding="utf-8") as f:
        for d in docs:
            f.write(json.dumps(d, ensure_ascii=False, sort_keys=True) + "\n")
    return p


def cmd_build(a) -> int:
    targets = registry.shelves() if a.shelf == ["all"] else a.shelf
    done: set[str] = set()
    summary = {}
    for sh in targets:
        if sh in done:
            continue
        r = registry.load(sh)
        for part, docs in r.parts.items():
            if part in done:
                continue
            done.add(part)
            p = _write(pathlib.Path(a.out), part, docs)
            summary[part] = {"docs": len(docs), "counts": counts(docs), "file": str(p), "meta": r.meta.get(part)}
            print(f"{part}: {len(docs)} documents -> {p}")
        if r.info:
            print(f"  info: {json.dumps(r.info, default=str)[:400]}")
    (pathlib.Path(a.out) / "build-summary.json").write_text(json.dumps(summary, indent=1, default=str))
    return 0


def cmd_verify(a) -> int:
    """Every edge whose target is on another shelf must resolve to a vertex in the built set."""
    out = pathlib.Path(a.out)
    ids: set[str] = set()
    edges = []
    for p in sorted(out.glob("*.jsonl")):
        for line in p.open(encoding="utf-8"):
            d = json.loads(line)
            if d["doc_type"] == "vertex":
                ids.add(d["id"])
            else:
                edges.append(d)
    dangling = Counter()
    examples = defaultdict(list)
    for e in edges:
        for end in ("src", "dst"):
            pk = e[f"{end}_pk"]
            if pk.startswith("xw:") or pk.startswith("tools:"):
                continue
            if e[end] not in ids:
                k = (e["pk"], e["label"], end, pk)
                dangling[k] += 1
                if len(examples[k]) < 3:
                    examples[k].append(e[end])
    for k, n in sorted(dangling.items()):
        print(f"DANGLING {n:5d}  partition={k[0]} label={k[1]} {k[2]} on {k[3]}  e.g. {examples[k]}")
    print(f"checked {len(edges)} edges against {len(ids)} vertices; {sum(dangling.values())} dangling ends")
    return 1 if dangling and a.strict else 0


def cmd_stage(a) -> int:
    from .shelf import stage
    from .store import connect
    c = connect()
    r = registry.load(a.shelf)
    for part, docs in r.parts.items():
        if a.only and part not in a.only:
            continue
        fw, ver = part.rsplit("@", 1)
        m = r.meta.get(part) or {}
        cs = stage(c.frameworks, framework=fw, version=ver, docs=docs, staged_by=a.staged_by,
                   requested_by=a.requested_by, publisher=m.get("publisher"), released=m.get("released"),
                   source_format=m.get("source_format"), source_uri=m.get("source_uri"))
        print(f"staged {part}: change set {cs['id']} ({cs['summary']})")
    return 0


def cmd_status(a) -> int:
    from .store import connect
    from .traverse import framework_status
    print(json.dumps(framework_status(connect(), a.framework), indent=1))
    return 0


def cmd_seed(a) -> int:
    from .promote import seed_policy
    from .store import connect
    seed_policy(connect().frameworks, approvers=a.approver)
    print("seeded role graph-approver and approval policies")
    return 0


def cmd_mirror(a) -> int:
    """One pass of the mirror job. Schedule it (e.g. every few minutes) inside the organisation; it is
    idempotent, so a re-run after a crash is safe. The token is saved only after a page is applied."""
    from .mirror import CosmosChangeFeed, LeaseStateStore, apply_changes, rebuild_all
    from .store import connect
    cs = connect(estate=True, leases=True)
    containers = {"frameworks": cs.frameworks, "tools": cs.tools, "estate": cs.estate}
    report = {}
    for name in a.containers:
        src = containers[name]

        def read_vertex(vid, pk, _c=src):
            try:
                return _c.read_item(item=vid, partition_key=pk)
            except Exception:  # noqa: BLE001 - a missing source vertex just means no copied fields
                return None
        if a.rebuild:
            report[name] = rebuild_all(src, containers=containers, source_container=name, read_vertex=read_vertex)
            continue
        feed = CosmosChangeFeed(src, LeaseStateStore(cs.leases), name=f"mirror:{name}")
        docs, token = feed.pages()
        report[name] = apply_changes(docs, containers=containers, source_container=name, read_vertex=read_vertex)
        if token:
            feed.commit(token)
    print(json.dumps(report, indent=1))
    return 0


def cmd_export(a) -> int:
    from .export import export_all
    from .store import connect
    cs = connect(estate="estate" in a.containers)
    picked = {n: getattr(cs, n) for n in a.containers}
    print(json.dumps(export_all(picked, a.out), indent=1))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="atlas-load", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("list")
    b = sp.add_parser("build")
    b.add_argument("shelf", nargs="+")
    b.add_argument("--out", default="out")
    v = sp.add_parser("verify")
    v.add_argument("--out", default="out")
    v.add_argument("--strict", action="store_true")
    s = sp.add_parser("stage")
    s.add_argument("shelf")
    s.add_argument("--staged-by", required=True)
    s.add_argument("--requested-by")
    s.add_argument("--only", nargs="*", help="stage only these partitions of the load result")
    st = sp.add_parser("status")
    st.add_argument("framework")
    se = sp.add_parser("seed-policy")
    se.add_argument("--approver", nargs="+", required=True)
    mi = sp.add_parser("mirror")
    mi.add_argument("--rebuild", action="store_true", help="regenerate every mirror from the primaries")
    mi.add_argument("--containers", nargs="+", default=["estate", "tools"], choices=["estate", "tools"])
    ex = sp.add_parser("export")
    ex.add_argument("--out", required=True)
    ex.add_argument("--containers", nargs="+", default=["frameworks", "tools"],
                    choices=["frameworks", "tools", "estate"])
    a = ap.parse_args(argv)
    if a.cmd == "list":
        print("\n".join(registry.shelves()))
        return 0
    return {"build": cmd_build, "verify": cmd_verify, "stage": cmd_stage, "status": cmd_status,
            "seed": cmd_seed, "seed-policy": cmd_seed, "mirror": cmd_mirror, "export": cmd_export}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
