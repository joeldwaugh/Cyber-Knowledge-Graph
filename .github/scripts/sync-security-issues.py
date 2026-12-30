#!/usr/bin/env python3
"""Keep one GitHub Issue per HIGH or CRITICAL security finding.

Reads security-scan findings artifacts and, when the API allows it, open
code-scanning alerts. Dedupes by a stable fingerprint in the issue body.
Closes issues when the finding disappears from a main-branch scan, and
reopens on regression unless the issue was dismissed as a false positive.
"""
from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HIGH = {"high", "critical"}
MARKER = "security-finding-fingerprint:"
DISMISS_LABEL = "false-positive"


def fingerprint(finding: dict) -> str:
    return "|".join(
        [
            str(finding.get("tool") or ""),
            str(finding.get("id") or ""),
            str(finding.get("path") or ""),
            str(finding.get("line") or 0),
        ]
    )


def api(method: str, url: str, token: str, body: dict | None = None):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.netloc != "api.github.com":
        raise RuntimeError(f"refusing non-GitHub API URL: {url}")
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "atlas-kg-security-issues",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            payload = json.loads(raw) if raw else {"message": str(exc)}
        except json.JSONDecodeError:
            payload = {"message": raw.decode("utf-8", "replace")}
        return exc.code, payload


def paged(url: str, token: str) -> list:
    items = []
    page = 1
    while True:
        sep = "&" if "?" in url else "?"
        status, payload = api("GET", f"{url}{sep}per_page=100&page={page}", token)
        if status >= 400:
            raise RuntimeError(f"GitHub API {status} for {url}: {payload}")
        if not payload:
            break
        items.extend(payload)
        if len(payload) < 100:
            break
        page += 1
    return items


def ensure_label(repo: str, token: str, name: str, color: str, description: str) -> None:
    status, _ = api("GET", f"https://api.github.com/repos/{repo}/labels/{urllib.parse.quote(name)}", token)
    if status == 200:
        return
    api(
        "POST",
        f"https://api.github.com/repos/{repo}/labels",
        token,
        {"name": name, "color": color, "description": description},
    )


def load_artifact_findings(artifacts: Path) -> list[dict]:
    findings = []
    for path in sorted(artifacts.rglob("findings.json")):
        rows = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(rows, list):
            findings.extend(rows)
    for path in sorted(artifacts.rglob("counts.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        for row in payload.get("items") or []:
            findings.append(row)
    return findings


def load_code_scanning(repo: str, token: str) -> list[dict]:
    status, payload = api(
        "GET",
        f"https://api.github.com/repos/{repo}/code-scanning/alerts?state=open&per_page=100",
        token,
    )
    if status >= 400:
        print(f"code-scanning alerts unavailable ({status}): {payload}")
        return []
    findings = []
    for alert in payload if isinstance(payload, list) else []:
        rule = alert.get("rule") or {}
        sev = (rule.get("security_severity_level") or rule.get("severity") or "").lower()
        if sev == "error":
            sev = "high"
        if sev == "warning":
            sev = "medium"
        loc = ((alert.get("most_recent_instance") or {}).get("location") or {})
        findings.append(
            {
                "tool": ((alert.get("tool") or {}).get("name") or "code-scanning").lower(),
                "id": rule.get("id") or "",
                "path": loc.get("path") or "",
                "line": loc.get("start_line") or 0,
                "severity": sev or "medium",
                "message": ((alert.get("most_recent_instance") or {}).get("message") or {}).get("text")
                or rule.get("description")
                or "",
                "alert_url": alert.get("html_url") or "",
            }
        )
    return findings


def high_findings(rows: list[dict]) -> dict[str, dict]:
    out = {}
    for row in rows:
        sev = str(row.get("severity") or "").lower()
        if sev not in HIGH:
            continue
        key = fingerprint(row)
        prev = out.get(key)
        if prev is None or (row.get("alert_url") and not prev.get("alert_url")):
            out[key] = row
    return out


def issue_fingerprint(issue: dict) -> str | None:
    body = issue.get("body") or ""
    for line in body.splitlines():
        if line.startswith(MARKER):
            return line.split(":", 1)[1].strip()
    return None


def labels_for(finding: dict) -> list[str]:
    tool = str(finding.get("tool") or "unknown").replace(" ", "-")
    sev = str(finding.get("severity") or "high")
    return ["security", f"severity:{sev}", f"tool:{tool}"]


def issue_body(finding: dict, run_url: str) -> str:
    fp = fingerprint(finding)
    baseline = finding.get("justification") or ""
    alert = finding.get("alert_url") or ""
    lines = [
        f"{MARKER} {fp}",
        "",
        f"- Tool: `{finding.get('tool')}`",
        f"- Rule: `{finding.get('id')}`",
        f"- Severity: **{finding.get('severity')}**",
        f"- Location: `{finding.get('path')}:{finding.get('line')}`",
        f"- Scan: {run_url}",
    ]
    if alert:
        lines.append(f"- Code scanning alert: {alert}")
    if baseline:
        lines.append(f"- Baseline justification: {baseline}")
    if finding.get("message") and finding.get("tool") not in {"gitleaks", "trufflehog"}:
        lines.extend(["", str(finding.get("message"))])
    lines.extend(
        [
            "",
            "Medium and low findings stay in Code Scanning only.",
            "If this is a false positive, add the `false-positive` label and close the issue with a reason.",
            "The sync job will not reopen a dismissed false positive.",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts-dir", required=True)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--run-url", default="")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if not args.repo:
        raise SystemExit("GITHUB_REPOSITORY is required")
    if not token and not args.dry_run:
        raise SystemExit("GITHUB_TOKEN is required")

    rows = load_artifact_findings(Path(args.artifacts_dir))
    if token:
        rows.extend(load_code_scanning(args.repo, token))
    findings = high_findings(rows)

    if args.dry_run:
        print(json.dumps({"findings": list(findings)}, indent=2))
        return 0

    for name, color, desc in [
        ("security", "b60205", "Security finding tracked from CI"),
        ("severity:high", "d93f0b", "High severity security finding"),
        ("severity:critical", "b60205", "Critical severity security finding"),
        ("false-positive", "c5def5", "Dismissed security finding"),
        ("security-coverage", "fbca04", "Scanner coverage gap"),
    ]:
        ensure_label(args.repo, token, name, color, desc)
    for finding in findings.values():
        tool = str(finding.get("tool") or "unknown").replace(" ", "-")
        ensure_label(args.repo, token, f"tool:{tool}", "5319e7", f"Findings from {tool}")
        sev = str(finding.get("severity") or "high")
        ensure_label(args.repo, token, f"severity:{sev}", "d93f0b", f"{sev} severity")

    issues = paged(f"https://api.github.com/repos/{args.repo}/issues?state=all", token)
    by_fp = {}
    for issue in issues:
        if "pull_request" in issue:
            continue
        fp = issue_fingerprint(issue)
        if fp:
            by_fp[fp] = issue

    created = updated = closed = reopened = 0
    for fp, finding in findings.items():
        title = f"[security] {finding.get('severity')} {finding.get('tool')} {finding.get('id')} {finding.get('path')}"
        body = issue_body(finding, args.run_url)
        labels = labels_for(finding)
        issue = by_fp.get(fp)
        if issue is None:
            status, payload = api(
                "POST",
                f"https://api.github.com/repos/{args.repo}/issues",
                token,
                {"title": title[:240], "body": body, "labels": labels},
            )
            if status >= 400:
                raise SystemExit(f"create issue failed: {payload}")
            created += 1
            continue
        issue_labels = {lbl.get("name") for lbl in issue.get("labels") or []}
        if issue.get("state") == "closed" and DISMISS_LABEL in issue_labels:
            continue
        if issue.get("state") == "closed":
            api(
                "PATCH",
                f"https://api.github.com/repos/{args.repo}/issues/{issue['number']}",
                token,
                {"state": "open", "labels": labels},
            )
            api(
                "POST",
                f"https://api.github.com/repos/{args.repo}/issues/{issue['number']}/comments",
                token,
                {"body": f"Reopened: finding is present again on the main-branch scan.\n\n{args.run_url}"},
            )
            reopened += 1
        else:
            api(
                "PATCH",
                f"https://api.github.com/repos/{args.repo}/issues/{issue['number']}",
                token,
                {"title": title[:240], "body": body, "labels": labels},
            )
            updated += 1

    for fp, issue in by_fp.items():
        if fp in findings:
            continue
        if issue.get("state") != "open":
            continue
        api(
            "POST",
            f"https://api.github.com/repos/{args.repo}/issues/{issue['number']}/comments",
            token,
            {"body": f"Closing: finding disappeared from the main-branch scan.\n\n{args.run_url}"},
        )
        api(
            "PATCH",
            f"https://api.github.com/repos/{args.repo}/issues/{issue['number']}",
            token,
            {"state": "closed", "state_reason": "completed"},
        )
        closed += 1

    print(
        json.dumps(
            {
                "high_or_critical": len(findings),
                "created": created,
                "updated": updated,
                "closed": closed,
                "reopened": reopened,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
