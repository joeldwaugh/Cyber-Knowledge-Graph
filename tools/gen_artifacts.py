"""Generate everything that derives from schema/atlas-schema.yaml (the single source of truth).

  python tools/gen_artifacts.py          # regenerate
  python tools/gen_artifacts.py --check  # fail if anything generated is stale (CI)

Outputs:
  generated/atlas-schema.json             JSON Schema (gen-json-schema --closed)
  generated/atlas_models.py               Pydantic v2 models (gen-pydantic)
  generated/mirror-rules.json             mirror-edge rules for the mirror job
  infra/terraform/generated/index-policy-<container>.json   Cosmos index policies
  src/thread_chart/schema_data/*          runtime copies used by the package
"""
from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schema" / "atlas-schema.yaml"
GEN = ROOT / "generated"
TF_GEN = ROOT / "infra" / "terraform" / "generated"
PKG_DATA = ROOT / "src" / "thread_chart" / "schema_data"
BIN = pathlib.Path(sys.executable).parent


def run(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        sys.stderr.write(r.stderr)
        raise SystemExit(f"failed: {' '.join(cmd)}")
    return r.stdout


def build() -> dict[pathlib.Path, str]:
    out: dict[pathlib.Path, str] = {}
    out[GEN / "atlas-schema.json"] = run([str(BIN / "gen-json-schema"), "--closed", str(SCHEMA)])
    # gen-pydantic embeds the absolute schema path; make it repo-relative so the output is identical on every machine
    out[GEN / "atlas_models.py"] = run([str(BIN / "gen-pydantic"), str(SCHEMA)]).replace(
        str(SCHEMA), "schema/atlas-schema.yaml")
    # runtime copies first, so schema_rules reads the fresh spec
    PKG_DATA.mkdir(parents=True, exist_ok=True)
    out[PKG_DATA / "atlas-schema.yaml"] = SCHEMA.read_text()
    out[PKG_DATA / "atlas-schema.json"] = out[GEN / "atlas-schema.json"]
    for p, txt in list(out.items()):
        if p.parent == PKG_DATA:
            p.write_text(txt)
    sys.path.insert(0, str(ROOT / "src"))
    from thread_chart import schema_rules  # noqa: E402
    schema_rules.spec.cache_clear(); schema_rules.class_info.cache_clear()
    schema_rules.edge_rules.cache_clear(); schema_rules.indexed_paths.cache_clear()
    for c in ("frameworks", "tools", "estate"):
        inc = sorted(set(schema_rules.indexed_paths(c)))
        policy = {"indexingMode": "consistent", "automatic": True,
                  "includedPaths": [{"path": p} for p in inc],
                  "excludedPaths": [{"path": "/*"}, {"path": "/\"_etag\"/?"}]}
        out[TF_GEN / f"index-policy-{c}.json"] = json.dumps(policy, indent=2) + "\n"
    rules = {k: {"mirror": r.mirror, "direction": r.mirror_dir, "container": r.container,
                 "mirror_container": r.mirror_container, "when": r.mirror_when}
             for k, r in sorted(schema_rules.edge_rules().items()) if r.mirror}
    out[GEN / "mirror-rules.json"] = json.dumps(rules, indent=2) + "\n"
    classes = {n: {k: v for k, v in i.items() if k not in ("abstract", "mixin")}
               for n, i in sorted(schema_rules.class_info().items()) if not i["abstract"] and not i["mixin"]}
    out[GEN / "classes.json"] = json.dumps(classes, indent=2) + "\n"
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.check:
        before = {p: p.read_text() if p.exists() else None for p in
                  [GEN / "atlas-schema.json", GEN / "atlas_models.py", GEN / "mirror-rules.json", GEN / "classes.json"]
                  + [TF_GEN / f"index-policy-{c}.json" for c in ("frameworks", "tools", "estate")]}
    out = build()
    stale = []
    for p, txt in out.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        if a.check and p in before and before[p] != txt:
            stale.append(str(p.relative_to(ROOT)))
        p.write_text(txt)
    if stale:
        print("STALE (regenerate and commit):", *stale, sep="\n  ")
        return 1
    print("generated:", *sorted(str(p.relative_to(ROOT)) for p in out), sep="\n  ")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
