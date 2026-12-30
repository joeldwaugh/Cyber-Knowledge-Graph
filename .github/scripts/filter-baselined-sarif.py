#!/usr/bin/env python3
"""Drop baseline-matched SARIF results before GitHub code scanning upload.

GitHub code scanning ignores SARIF suppressions, so a baselined result left
in the uploaded file can still fail the GHAS check even when
security-gate.py accepts it. The unfiltered SARIF stays in the job artifact.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def norm_path(path: str) -> str:
    text = (path or "").replace("\\", "/")
    if text.startswith("./"):
        text = text[2:]
    return text


def load_json(path: Path):
    if not path.exists() or not path.read_text(encoding="utf-8").strip():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def matched(tool: str, rule_id: str, path: str, line: int, baseline: list[dict]) -> dict | None:
    for row in baseline:
        if row.get("tool") and row["tool"] != tool:
            continue
        if row.get("id") and str(row["id"]) != rule_id:
            continue
        if row.get("path") and norm_path(row["path"]) != path:
            continue
        if row.get("line") not in (None, 0, line) and int(row.get("line") or 0) != line:
            continue
        if not row.get("justification"):
            continue
        return row
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sarif", required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--tool", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    src = Path(args.sarif)
    data = load_json(src)
    if data is None:
        raise SystemExit(f"missing SARIF: {src}")
    baseline = list((load_json(Path(args.baseline)) or {}).get("findings") or [])
    removed = 0
    for run in data.get("runs") or []:
        kept = []
        for result in run.get("results") or []:
            rule_id = result.get("ruleId") or ((result.get("rule") or {}).get("id") or "")
            loc = ((result.get("locations") or [{}])[0].get("physicalLocation") or {})
            path = norm_path(((loc.get("artifactLocation") or {}).get("uri") or ""))
            line = int(((loc.get("region") or {}).get("startLine") or 0))
            if matched(args.tool, str(rule_id), path, line, baseline):
                removed += 1
                continue
            kept.append(result)
        run["results"] = kept
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"tool": args.tool, "removed": removed, "out": str(out)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
