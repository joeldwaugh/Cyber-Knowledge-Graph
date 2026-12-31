#!/usr/bin/env python3
"""Normalize scanner reports, apply the triaged baseline, and write counts.

The gate fails only on new high or critical findings, and on any secret
finding that is not a documented fixture exclusion or a triaged baseline
entry. Medium, low, and informational findings stay advisory.
"""
from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from pathlib import Path

HIGH = {"critical", "high", "error"}
SECRET_TOOLS = {"gitleaks", "trufflehog"}


def load_json(path: Path):
    if not path.exists() or not path.read_text(encoding="utf-8").strip():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def norm_path(path: str) -> str:
    text = (path or "").replace("\\", "/")
    roots = [
        str(Path(__file__).resolve().parents[2]).replace("\\", "/"),
        (os.environ.get("GITHUB_WORKSPACE") or "").replace("\\", "/"),
    ]
    for root in roots:
        prefix = root.rstrip("/") + "/"
        if root and text.startswith(prefix):
            text = text[len(prefix) :]
            break
    if text.startswith("./"):
        text = text[2:]
    return text


def severity_of(raw: str | None, fallback: str = "medium") -> str:
    value = (raw or fallback).strip().lower()
    aliases = {
        "error": "high",
        "warning": "medium",
        "note": "low",
        "info": "low",
        "informational": "low",
        "moderate": "medium",
        "unknown": "medium",
    }
    return aliases.get(value, value)


def add(findings: list[dict], **row) -> None:
    row["path"] = norm_path(row.get("path") or "")
    row["severity"] = severity_of(row.get("severity"))
    row["id"] = str(row.get("id") or "")
    row["line"] = int(row.get("line") or 0)
    findings.append(row)


def from_sarif(tool: str, path: Path, findings: list[dict]) -> None:
    data = load_json(path)
    if not data:
        return
    for run in data.get("runs") or []:
        sarif_tool = run.get("tool") or {}
        rules = {}
        for component in [sarif_tool.get("driver") or {}, *(sarif_tool.get("extensions") or [])]:
            for rule in component.get("rules") or []:
                if rule.get("id"):
                    rules[rule["id"]] = rule
        for result in run.get("results") or []:
            rule_id = result.get("ruleId") or ((result.get("rule") or {}).get("id") or "")
            rule = rules.get(rule_id) or {}
            props = rule.get("properties") or {}
            raw_score = props.get("security-severity")
            if raw_score is not None and str(raw_score).replace(".", "", 1).isdigit():
                score = float(raw_score)
                sev = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
            else:
                sev = result.get("level") or props.get("problem.severity")
            loc = ((result.get("locations") or [{}])[0].get("physicalLocation") or {})
            artifact = ((loc.get("artifactLocation") or {}).get("uri") or "")
            line = ((loc.get("region") or {}).get("startLine") or 0)
            add(
                findings,
                tool=tool,
                id=rule_id,
                path=artifact,
                line=line,
                severity=sev,
                message=((result.get("message") or {}).get("text") or "")[:240],
            )


def from_bandit(path: Path, findings: list[dict]) -> None:
    data = load_json(path)
    if not data:
        return
    for row in data.get("results") or []:
        add(
            findings,
            tool="bandit",
            id=row.get("test_id"),
            path=row.get("filename"),
            line=row.get("line_number"),
            severity=row.get("issue_severity"),
            message=row.get("issue_text"),
        )


def from_gitleaks(path: Path, findings: list[dict]) -> None:
    data = load_json(path)
    if data is None:
        return
    rows = data if isinstance(data, list) else data.get("findings") or data.get("leaks") or []
    for row in rows:
        add(
            findings,
            tool="gitleaks",
            id=row.get("RuleID") or row.get("rule") or "secret",
            path=row.get("File") or row.get("file"),
            line=row.get("StartLine") or row.get("line"),
            severity="high",
            message=row.get("Description") or "secret finding",
            secret=True,
        )


def from_pip_audit(path: Path, findings: list[dict]) -> None:
    data = load_json(path)
    if not data:
        return
    deps = data.get("dependencies", data if isinstance(data, list) else [])
    seen = set()
    for dep in deps:
        name = dep.get("name")
        version = dep.get("version")
        for vuln in dep.get("vulns") or []:
            key = (name, version, vuln.get("id"))
            if key in seen:
                continue
            seen.add(key)
            aliases = vuln.get("aliases") or []
            sev = "high"
            desc = vuln.get("description") or ""
            if "critical" in desc.lower():
                sev = "critical"
            add(
                findings,
                tool="pip-audit",
                id=vuln.get("id"),
                path=f"{name}=={version}",
                line=0,
                severity=sev,
                message=f"{name}=={version} {vuln.get('id')} aliases={aliases} fix={vuln.get('fix_versions')}",
            )


def from_osv(path: Path, findings: list[dict]) -> None:
    data = load_json(path)
    if not data:
        return
    seen = set()
    for result in data.get("results") or []:
        source = ((result.get("source") or {}).get("path") or "")
        for pkg in result.get("packages") or []:
            info = pkg.get("package") or {}
            name = info.get("name")
            version = info.get("version")
            for vuln in pkg.get("vulnerabilities") or []:
                vid = vuln.get("id")
                key = (name, version, vid)
                if key in seen:
                    continue
                seen.add(key)
                db = (vuln.get("database_specific") or {}).get("severity")
                sev = db or "high"
                add(
                    findings,
                    tool="osv-scanner",
                    id=vid,
                    path=f"{name}=={version}",
                    line=0,
                    severity=sev,
                    message=f"{source} {name}@{version} {vid} aliases={vuln.get('aliases')}",
                )


def from_trivy(path: Path, findings: list[dict], tool: str) -> None:
    data = load_json(path)
    if not data:
        return
    for result in data.get("Results") or []:
        target = result.get("Target") or ""
        for vuln in result.get("Vulnerabilities") or []:
            add(
                findings,
                tool=tool,
                id=vuln.get("VulnerabilityID"),
                path=target,
                line=0,
                severity=vuln.get("severity") or vuln.get("Severity"),
                message=f"{vuln.get('PkgName')} {vuln.get('VulnerabilityID')}",
            )
        for mis in result.get("Misconfigurations") or []:
            if mis.get("Status") != "FAIL":
                continue
            line = ((mis.get("CauseMetadata") or {}).get("StartLine") or 0)
            add(
                findings,
                tool=tool,
                id=mis.get("ID"),
                path=target,
                line=line,
                severity=mis.get("Severity"),
                message=mis.get("Title"),
            )
        for secret in result.get("Secrets") or []:
            add(
                findings,
                tool=tool,
                id=secret.get("RuleID"),
                path=target,
                line=secret.get("StartLine"),
                severity=secret.get("Severity") or "high",
                message=secret.get("Title"),
                secret=True,
            )


def from_hadolint(path: Path, findings: list[dict]) -> None:
    data = load_json(path)
    if not data:
        return
    rows = data if isinstance(data, list) else data.get("findings") or []
    for row in rows:
        add(
            findings,
            tool="hadolint",
            id=row.get("code"),
            path=row.get("file"),
            line=row.get("line"),
            severity=row.get("level"),
            message=row.get("message"),
        )


def load_baseline(path: Path) -> list[dict]:
    data = load_json(path) or {}
    return list(data.get("findings") or [])


def matched(finding: dict, baseline: list[dict]) -> dict | None:
    for row in baseline:
        if row.get("tool") and row["tool"] != finding["tool"]:
            continue
        if row.get("id") and str(row["id"]) != finding["id"]:
            continue
        if row.get("path") and norm_path(row["path"]) != finding["path"]:
            continue
        if row.get("line") not in (None, 0, finding["line"]) and int(row.get("line") or 0) != finding["line"]:
            continue
        if not row.get("justification"):
            continue
        return row
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--sarif")
    parser.add_argument("--json")
    parser.add_argument("--kind", default="sarif")
    args = parser.parse_args()

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    findings: list[dict] = []
    if args.sarif:
        from_sarif(args.tool, Path(args.sarif), findings)
    if args.json:
        kind = args.kind
        path = Path(args.json)
        if kind == "bandit":
            from_bandit(path, findings)
        elif kind == "gitleaks":
            from_gitleaks(path, findings)
        elif kind == "pip-audit":
            from_pip_audit(path, findings)
        elif kind == "osv":
            from_osv(path, findings)
        elif kind == "trivy":
            from_trivy(path, findings, args.tool)
        elif kind == "hadolint":
            from_hadolint(path, findings)
        elif kind == "sarif":
            from_sarif(args.tool, path, findings)

    baseline = load_baseline(Path(args.baseline))
    counts = Counter(f["severity"] for f in findings)
    blocking = []
    advisory = []
    baselined = []
    for finding in findings:
        hit = matched(finding, baseline)
        finding["baselined"] = bool(hit)
        if hit:
            finding["justification"] = hit["justification"]
            baselined.append(finding)
        secret = finding.get("secret") or finding["tool"] in SECRET_TOOLS
        high = finding["severity"] in {"critical", "high"}
        if (secret or high) and not hit:
            blocking.append(finding)
        else:
            advisory.append(finding)

    payload = {
        "suite": args.tool,
        "commit": args.commit,
        "outcome": "fail" if blocking else "pass",
        "total": len(findings),
        "blocking": len(blocking),
        "advisory": len(advisory),
        "baselined": len(baselined),
        "passed": 0 if blocking else 1,
        "failed": len(blocking),
        "errors": 0,
        "skipped": 0,
        "findings": {
            "critical": counts.get("critical", 0),
            "high": counts.get("high", 0),
            "medium": counts.get("medium", 0),
            "low": counts.get("low", 0),
        },
        "items": findings,
        "blocking_items": blocking,
    }
    (out / "counts.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (out / "findings.json").write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")

    lines = [
        f"## {args.tool}",
        "",
        f"- Commit: `{args.commit}`",
        f"- Outcome: **{payload['outcome']}**",
        f"- Total findings: **{payload['total']}**",
        f"- Blocking new high/critical or secrets: **{payload['blocking']}**",
        f"- Baselined: **{payload['baselined']}**",
        f"- Critical: **{payload['findings']['critical']}**",
        f"- High: **{payload['findings']['high']}**",
        f"- Medium: **{payload['findings']['medium']}**",
        f"- Low: **{payload['findings']['low']}**",
        "",
    ]
    if findings:
        lines.extend(["| Severity | ID | Path | Line | Baselined | Message |", "|---|---|---|---:|---|---|"])
        for row in findings:
            lines.append(
                f"| {row['severity']} | {row['id']} | {row['path']} | {row['line']} | "
                f"{'yes' if row['baselined'] else 'no'} | "
                f"{'' if row.get('secret') or row['tool'] in SECRET_TOOLS else str(row.get('message') or '').replace('|', '/')} |"
            )
        lines.append("")
    text = "\n".join(lines)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text)
    if blocking:
        print(f"{args.tool} gate failed with {len(blocking)} blocking finding(s)")
        print("See counts.json in the job artifact for rule ids and locations.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
