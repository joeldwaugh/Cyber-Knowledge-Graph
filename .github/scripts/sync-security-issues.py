#!/usr/bin/env python3
"""Keep one GitHub Issue per HIGH or CRITICAL root cause.

Severity comes from the repository gate artifacts, not from GitHub
code-scanning alert severity. Dependency aliases are normalized with OSV.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HIGH = {"high", "critical"}
MARKER = "security-finding-fingerprint:"
DISMISS_LABEL = "false-positive"
DUPLICATE_LABEL = "duplicate"
NEARBY_LINES = 5
RULE_FAMILY = {
    "B103": "overly-permissive-file",
    "py/overly-permissive-file": "overly-permissive-file",
}
PACKAGE_RE = re.compile(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)")
AT_PACKAGE_RE = re.compile(r"([A-Za-z0-9_.-]+)@([A-Za-z0-9_.+-]+)")
ALIAS_RE = re.compile(r"(?:CVE|GHSA|PYSEC)-[A-Za-z0-9-]+")
SEV_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}
SCORECARD_CHECKS = {
    "BranchProtectionID": "Branch-Protection",
    "BranchProtection": "Branch-Protection",
    "Branch-Protection": "Branch-Protection",
    "CodeReviewID": "Code-Review",
    "CodeReview": "Code-Review",
    "Code-Review": "Code-Review",
    "MaintainedID": "Maintained",
    "Maintained": "Maintained",
}
REPAIR_CANONICALS: dict[int, list[int]] = {}
PATH_MIGRATION_FILE = Path(__file__).resolve().parents[2] / "security" / "path-migration.json"


def load_path_migrations(path: Path | None = None) -> list[tuple[str, str]]:
    target = path or PATH_MIGRATION_FILE
    if not target.exists():
        return []
    payload = json.loads(target.read_text(encoding="utf-8"))
    rows = payload.get("prefixes") or payload.get("paths") or []
    migrations = []
    for row in rows:
        src = str(row.get("from") or "")
        dst = str(row.get("to") or "")
        if src and dst:
            migrations.append((src, dst))
    return migrations


PATH_MIGRATIONS = load_path_migrations()


def migrate_path(path: str) -> str:
    text = str(path or "")
    for src, dst in PATH_MIGRATIONS:
        if text == src.rstrip("/"):
            return dst.rstrip("/")
        if text.startswith(src):
            return dst + text[len(src) :]
    return text


def migrate_fingerprint(fp: str) -> str:
    if not fp:
        return fp
    parts = fp.split("|")
    if len(parts) >= 4:
        parts[2] = migrate_path(parts[2])
        return "|".join(parts)
    return fp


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
    seen = set()
    paths = list(artifacts.rglob("findings.json")) + list(artifacts.rglob("counts.json"))
    for path in sorted(paths):
        payload = json.loads(path.read_text(encoding="utf-8"))
        rows = payload if isinstance(payload, list) else payload.get("items") or []
        for row in rows:
            key = (
                str(row.get("tool") or ""),
                str(row.get("id") or ""),
                str(row.get("path") or ""),
                str(row.get("line") or 0),
            )
            if key in seen:
                continue
            seen.add(key)
            findings.append(row)
    return findings


def old_fingerprint(finding: dict) -> str:
    return "|".join(
        [
            str(finding.get("tool") or ""),
            str(finding.get("id") or ""),
            str(finding.get("path") or ""),
            str(finding.get("line") or 0),
        ]
    )


def package_version(finding: dict) -> str | None:
    path = str(finding.get("path") or "")
    match = PACKAGE_RE.search(path)
    if match:
        return f"{match.group(1)}@{match.group(2)}"
    message = str(finding.get("message") or "")
    match = PACKAGE_RE.search(message) or AT_PACKAGE_RE.search(message)
    if match:
        return f"{match.group(1)}@{match.group(2)}"
    return None


def alias_ids(finding: dict) -> set[str]:
    ids = {str(finding.get("id") or "")}
    ids.update(ALIAS_RE.findall(str(finding.get("message") or "")))
    return {item for item in ids if item}


def fetch_osv_aliases(vuln_id: str, cache: dict[str, set[str]]) -> set[str]:
    if vuln_id in cache:
        return cache[vuln_id]
    url = f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vuln_id)}"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.netloc != "api.osv.dev":
        cache[vuln_id] = {vuln_id}
        return cache[vuln_id]
    req = urllib.request.Request(url, headers={"User-Agent": "atlas-kg-security-issues"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.loads(resp.read())
        ids = {str(payload.get("id") or vuln_id)}
        ids.update(str(item) for item in payload.get("aliases") or [])
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError):
        ids = {vuln_id}
    for item in list(ids):
        cache[item] = ids
    cache[vuln_id] = ids
    return ids


def canonical_advisory(ids: set[str]) -> str:
    for prefix in ("CVE-", "GHSA-", "PYSEC-"):
        matches = sorted(item for item in ids if item.startswith(prefix))
        if matches:
            return matches[0]
    return sorted(ids)[0] if ids else "unknown"


def is_false_positive(finding: dict) -> bool:
    text = str(finding.get("justification") or "").strip().lower()
    return text.startswith("false positive")


def gate_findings(rows: list[dict]) -> list[dict]:
    kept = []
    for row in rows:
        sev = str(row.get("severity") or "").lower()
        if sev not in HIGH:
            continue
        if is_false_positive(row):
            continue
        kept.append(row)
    return kept


def expand_aliases(finding: dict, cache: dict[str, set[str]], fetch: bool) -> set[str]:
    ids = alias_ids(finding)
    if not fetch:
        return ids
    expanded = set(ids)
    for vuln_id in list(ids):
        expanded.update(fetch_osv_aliases(vuln_id, cache))
    return expanded


def scorecard_check_name(value: str) -> str:
    text = str(value or "").strip()
    if text in SCORECARD_CHECKS:
        return SCORECARD_CHECKS[text]
    if text.endswith("ID") and text[:-2]:
        return text[:-2]
    return text or "unknown"


def group_key(finding: dict, alias_cache: dict[str, set[str]], fetch_osv: bool) -> str:
    tool = str(finding.get("tool") or "")
    if tool == "scorecard":
        return f"posture|scorecard|{scorecard_check_name(str(finding.get('id') or finding.get('name') or ''))}"
    package = package_version(finding)
    if package and tool in {"osv-scanner", "pip-audit", "dependency-review"}:
        ids = expand_aliases(finding, alias_cache, fetch_osv)
        return f"dep|{package}|{canonical_advisory(ids)}"
    family = RULE_FAMILY.get(str(finding.get("id") or ""), str(finding.get("id") or ""))
    return f"code|{family}|{finding.get('path')}|{int(finding.get('line') or 0)}"


def cluster_code_groups(groups: dict[str, list[dict]]) -> dict[str, list[dict]]:
    code_items = []
    other = {}
    for key, rows in groups.items():
        if key.startswith("code|"):
            code_items.append((key, rows))
        else:
            other[key] = rows
    buckets: dict[tuple[str, str], list[tuple[int, dict]]] = {}
    for key, rows in code_items:
        _, family, path, line = key.split("|", 3)
        buckets.setdefault((family, path), [])
        for row in rows:
            buckets[(family, path)].append((int(row.get("line") or line or 0), row))
    clustered = dict(other)
    for (family, path), items in buckets.items():
        items.sort(key=lambda item: item[0])
        current: list[dict] = []
        start = end = None
        for line, row in items:
            if start is None:
                start = end = line
                current = [row]
                continue
            if line - end <= NEARBY_LINES:
                end = line
                current.append(row)
                continue
            clustered[f"code|{family}|{path}|{start}-{end}"] = current
            start = end = line
            current = [row]
        if current:
            clustered[f"code|{family}|{path}|{start}-{end}"] = current
    return clustered


def group_findings(rows: list[dict], fetch_osv: bool = True) -> dict[str, dict]:
    alias_cache: dict[str, set[str]] = {}
    raw: dict[str, list[dict]] = {}
    for row in gate_findings(rows):
        raw.setdefault(group_key(row, alias_cache, fetch_osv), []).append(row)
    clustered = cluster_code_groups(raw)
    groups = {}
    for key, members in clustered.items():
        severity = max((str(item.get("severity") or "low") for item in members), key=lambda sev: SEV_RANK.get(sev, 0))
        alias_ids_for_group = set()
        for item in members:
            alias_ids_for_group.update(expand_aliases(item, alias_cache, fetch_osv))
        groups[key] = {
            "key": key,
            "severity": severity,
            "members": members,
            "tools": sorted({str(item.get("tool") or "") for item in members}),
            "ids": sorted({str(item.get("id") or "") for item in members} | alias_ids_for_group),
            "paths": sorted({str(item.get("path") or "") for item in members}),
        }
    return groups


def issue_fingerprint(issue: dict) -> str | None:
    for line in (issue.get("body") or "").splitlines():
        if line.startswith(MARKER):
            return line.split(":", 1)[1].strip()
    return None


def issue_labels(issue: dict) -> set[str]:
    return {lbl.get("name") for lbl in issue.get("labels") or []}


def labels_for(group: dict) -> list[str]:
    labels = ["security", f"severity:{group['severity']}"]
    for tool in group["tools"]:
        labels.append(f"tool:{tool.replace(' ', '-')}")
    return labels


def issue_title(group: dict) -> str:
    key = group["key"]
    if key.startswith("dep|"):
        _, package, advisory = key.split("|", 2)
        return f"[security] {group['severity']} {package} {advisory}"
    if key.startswith("posture|"):
        return f"[security] {group['severity']} scorecard {group['ids'][0]}"
    return f"[security] {group['severity']} {key.split('|')[1]} {group['paths'][0]}"


def issue_body(group: dict, run_url: str) -> str:
    lines = [
        f"{MARKER} {group['key']}",
        "",
        f"- Severity: **{group['severity']}** (repository gate)",
        f"- Tools: {', '.join(f'`{tool}`' for tool in group['tools'])}",
        f"- Rules: {', '.join(f'`{rule}`' for rule in group['ids'])}",
        f"- Scan: {run_url}",
        "",
        "Occurrences:",
    ]
    for item in group["members"]:
        lines.append(
            f"- `{item.get('tool')}` `{item.get('id')}` `{item.get('path')}:{item.get('line')}`"
        )
        if item.get("justification"):
            lines.append(f"  - Baseline: {item.get('justification')}")
    lines.extend(
        [
            "",
            "Medium and low findings stay in Code Scanning only.",
            "If this is a false positive, add the `false-positive` label and close the issue with a reason.",
            "The sync job will not reopen a dismissed false positive.",
        ]
    )
    return "\n".join(lines) + "\n"



def repo_root() -> Path:
    workspace = os.environ.get("GITHUB_WORKSPACE")
    if workspace:
        return Path(workspace)
    return Path(__file__).resolve().parents[2]


def looks_like_repo_path(path: str) -> bool:
    text = str(path or "")
    if not text or text == "no file associated with this alert":
        return False
    if "==" in text or text.startswith("ci-results/"):
        return False
    if "/" in text:
        return True
    return text.endswith((".py", ".yml", ".yaml", ".json", ".md", ".rego", ".toml", ".pem", ".sh"))


def finding_matches_fingerprint(fp: str, row: dict) -> bool:
    migrated = migrate_fingerprint(fp)
    if old_fingerprint(row) in {fp, migrated}:
        return True
    tool, rule, path, line = fingerprint_parts(fp)
    migrated_path = migrate_path(path)
    row_path = str(row.get("path") or "")
    same_rule = str(row.get("id") or "") == rule or rule in alias_ids(row)
    same_path = row_path in {path, migrated_path} or path.endswith(row_path) or migrated_path.endswith(row_path)
    same_line = str(row.get("line") or 0) == str(line or 0) or str(line) in {"", "0", "1"}
    return bool(same_rule and same_path and (same_line or looks_like_repo_path(path) is False))


def matching_findings(fp: str, rows: list[dict]) -> list[dict]:
    return [row for row in rows if finding_matches_fingerprint(fp, row)]


def close_reason(fp: str, rows: list[dict], root: Path | None = None) -> str:
    """Explain why an unmatched finding issue is being closed."""
    matches = matching_findings(fp, rows)
    if matches:
        severities = {str(row.get("severity") or "").lower() for row in matches}
        if severities.isdisjoint(HIGH):
            return "the repository gate does not rate this finding high or critical"
    _tool, _rule, path, _line = fingerprint_parts(fp)
    migrated = migrate_path(path)
    base = root or repo_root()
    if looks_like_repo_path(path):
        original_exists = (base / path).exists()
        migrated_exists = (base / migrated).exists()
        if migrated != path and not migrated_exists:
            return (
                f"the finding moved from {path} to {migrated}, "
                "which is not present in this repository"
            )
        if not original_exists and not migrated_exists:
            return f"the path no longer exists: {path}"
        if migrated != path and not original_exists:
            return f"the finding path moved from {path} to {migrated}"
    if not matches:
        return "the root cause disappeared from the main-branch scan"
    return "the repository gate does not rate this finding high or critical"


def fingerprint_parts(fp: str) -> tuple[str, str, str, str]:
    parts = fp.split("|")
    while len(parts) < 4:
        parts.append("")
    return parts[0], parts[1], parts[2], parts[3]


def normalize_fingerprint(fp: str) -> str:
    if fp.startswith("posture|scorecard|"):
        return f"posture|scorecard|{scorecard_check_name(fp.split('|', 2)[2])}"
    return fp


def eligible_canonical(issue: dict) -> bool:
    labels = issue_labels(issue)
    if DISMISS_LABEL in labels and issue.get("state") == "closed":
        return False
    return issue.get("state") in {"open", "closed"}


def match_issue_group(fp: str, groups: dict[str, dict], rows: list[dict]) -> str | None:
    fp = migrate_fingerprint(fp)
    normalized = normalize_fingerprint(fp)
    if normalized in groups:
        return normalized
    if fp in groups:
        return fp
    if fp.startswith("posture|scorecard|") or fp.startswith("scorecard|"):
        check = scorecard_check_name(fp.split("|")[2] if fp.startswith("posture|") else fingerprint_parts(fp)[1])
        key = f"posture|scorecard|{check}"
        if key in groups:
            return key
    tool, rule, path, line = fingerprint_parts(fp)
    tool_aliases = {tool, tool.replace(" ", "-"), "semgrep" if tool.startswith("semgrep") else tool}
    for key, group in groups.items():
        for member in group["members"]:
            if old_fingerprint(member) == fp:
                return key
            same_rule = str(member.get("id") or "") == rule or rule in alias_ids(member)
            same_path = str(member.get("path") or "") == path or path.endswith(str(member.get("path") or ""))
            same_line = str(member.get("line") or 0) == str(line or 0) or str(line) in {"", "0", "1"}
            if same_rule and (same_path or package_version(member)) and (same_line or key.startswith("dep|") or key.startswith("code|")):
                if key.startswith("code|") and str(member.get("path") or "") != path:
                    continue
                if key.startswith("dep|"):
                    package = package_version(member) or ""
                    if package and package.split("@", 1)[0] not in path and package.replace("@", "==") not in path and "requirements-resolved" not in path and package.split("@", 1)[0] not in fp:
                        if str(member.get("id") or "") != rule and rule not in alias_ids(member):
                            continue
                return key
            if key.startswith("dep|") and rule in set(group["ids"]) | {part for member in group["members"] for part in alias_ids(member)}:
                return key
    for row in rows:
        if old_fingerprint(row) == fp:
            return None
        if str(row.get("id") or "") == rule and str(row.get("path") or "") == path and str(row.get("line") or 0) == str(line or 0):
            return None
        if tool_aliases and str(row.get("id") or "") == rule and str(row.get("path") or "") == path:
            return None
    return None


def migration_plan(issues: list[dict], groups: dict[str, dict], rows: list[dict]) -> dict:
    false_positive_rows = [row for row in rows if is_false_positive(row)]
    mapping = []
    canonical_for_group: dict[str, int] = {}
    matched_group: dict[int, str] = {}

    for issue in issues:
        if "pull_request" in issue:
            continue
        fp = issue_fingerprint(issue)
        if not fp:
            continue
        if not eligible_canonical(issue):
            continue
        group = match_issue_group(fp, groups, rows)
        if group:
            matched_group[issue["number"]] = group
            current = canonical_for_group.get(group)
            if current is None or issue["number"] < current:
                canonical_for_group[group] = issue["number"]

    for issue in issues:
        if "pull_request" in issue:
            continue
        fp = issue_fingerprint(issue)
        if not fp:
            continue
        labels = issue_labels(issue)
        number = issue["number"]
        if DISMISS_LABEL in labels and issue.get("state") == "closed":
            mapping.append({"issue": number, "action": "keep-closed-false-positive", "canonical": None, "fingerprint": fp})
            continue
        tool, rule, path, line = fingerprint_parts(fp)
        migrated_path = migrate_path(path)
        fp_hit = any(
            str(row.get("id") or "") == rule and migrate_path(str(row.get("path") or "")) == migrated_path
            for row in false_positive_rows
        )
        if fp_hit:
            reason = next(
                (
                    row.get("justification")
                    for row in false_positive_rows
                    if str(row.get("id") or "") == rule and migrate_path(str(row.get("path") or "")) == migrated_path
                ),
                "False positive",
            )
            mapping.append(
                {
                    "issue": number,
                    "action": "close-false-positive",
                    "canonical": None,
                    "fingerprint": fp,
                    "reason": reason,
                }
            )
            continue
        group = matched_group.get(number) or match_issue_group(fp, groups, rows)
        if group:
            canonical = canonical_for_group[group]
            if number == canonical:
                action = "keep-canonical"
            elif issue.get("state") == "open":
                action = "close-duplicate"
            else:
                action = "keep-closed-duplicate"
            mapping.append({"issue": number, "action": action, "canonical": canonical, "group": group, "fingerprint": fp})
            continue
        scorecard_fp = fp.startswith("posture|scorecard|") or fp.startswith("scorecard|") or tool == "scorecard"
        if scorecard_fp:
            mapping.append({"issue": number, "action": "keep-pending-scorecard", "canonical": number, "fingerprint": fp})
            continue
        if normalize_fingerprint(fp) in groups or fp in groups:
            mapping.append({"issue": number, "action": "keep-canonical", "canonical": number, "fingerprint": fp})
            continue
        mapping.append(
            {
                "issue": number,
                "action": "close-not-gate-high",
                "canonical": None,
                "fingerprint": fp,
                "reason": close_reason(fp, rows),
            }
        )
    mapping.sort(key=lambda row: row["issue"])
    return {
        "expected_canonical_count": len(groups),
        "canonical_for_group": canonical_for_group,
        "mapping": mapping,
    }


def apply_plan(repo: str, token: str, issues: list[dict], groups: dict[str, dict], plan: dict, run_url: str, rows: list[dict]) -> dict:
    by_number = {issue["number"]: issue for issue in issues if "pull_request" not in issue}
    created = updated = closed = reopened = 0
    canonical_numbers = dict(plan["canonical_for_group"])

    for key, group in groups.items():
        title = issue_title(group)[:240]
        body = issue_body(group, run_url)
        labels = labels_for(group)
        number = canonical_numbers.get(key)
        if number is None:
            status, payload = api(
                "POST",
                f"https://api.github.com/repos/{repo}/issues",
                token,
                {"title": title, "body": body, "labels": labels},
            )
            if status >= 400:
                raise SystemExit(f"create issue failed: {payload}")
            canonical_numbers[key] = payload["number"]
            created += 1
            continue
        issue = by_number[number]
        labels_now = issue_labels(issue)
        if issue.get("state") == "closed" and DISMISS_LABEL in labels_now:
            continue
        if issue.get("state") == "closed":
            api(
                "PATCH",
                f"https://api.github.com/repos/{repo}/issues/{number}",
                token,
                {"state": "open", "title": title, "body": body, "labels": labels},
            )
            api(
                "POST",
                f"https://api.github.com/repos/{repo}/issues/{number}/comments",
                token,
                {"body": f"Reopened: root cause is present again on the main-branch scan.\n\n{run_url}"},
            )
            reopened += 1
        else:
            api(
                "PATCH",
                f"https://api.github.com/repos/{repo}/issues/{number}",
                token,
                {"title": title, "body": body, "labels": labels},
            )
            updated += 1

    for row in plan["mapping"]:
        issue = by_number[row["issue"]]
        if issue.get("state") != "open":
            continue
        if row["action"] in {"keep-canonical", "keep-closed-duplicate", "keep-closed-false-positive", "keep-pending-scorecard"}:
            continue
        if row["action"] == "close-duplicate":
            canonical = canonical_numbers.get(row.get("group")) or row.get("canonical")
            api(
                "POST",
                f"https://api.github.com/repos/{repo}/issues/{row['issue']}/comments",
                token,
                {"body": f"Closing as a duplicate of #{canonical}.\n\n{run_url}"},
            )
            api(
                "PATCH",
                f"https://api.github.com/repos/{repo}/issues/{row['issue']}",
                token,
                {"state": "closed", "state_reason": "not_planned", "labels": sorted(issue_labels(issue) | {DUPLICATE_LABEL, "security"})},
            )
            closed += 1
        elif row["action"] == "close-false-positive":
            api(
                "POST",
                f"https://api.github.com/repos/{repo}/issues/{row['issue']}/comments",
                token,
                {"body": f"Closing as a false positive. {row.get('reason') or row['fingerprint']}\n\n{run_url}"},
            )
            api(
                "PATCH",
                f"https://api.github.com/repos/{repo}/issues/{row['issue']}",
                token,
                {"state": "closed", "state_reason": "not_planned", "labels": sorted(issue_labels(issue) | {DISMISS_LABEL, "security"})},
            )
            closed += 1
        elif row["action"] == "close-not-gate-high":
            api(
                "POST",
                f"https://api.github.com/repos/{repo}/issues/{row['issue']}/comments",
                token,
                {"body": f"Closing: {row.get('reason') or close_reason(row.get('fingerprint') or '', rows)}.\n\n{run_url}"},
            )
            api(
                "PATCH",
                f"https://api.github.com/repos/{repo}/issues/{row['issue']}",
                token,
                {"state": "closed", "state_reason": "not_planned"},
            )
            closed += 1

    # Close canonical issues whose root cause disappeared, unless dismissed.
    live_canonicals = set(canonical_numbers.values())
    for issue in issues:
        if "pull_request" in issue or issue.get("state") != "open":
            continue
        fp = issue_fingerprint(issue)
        migrated = migrate_fingerprint(fp) if fp else ""
        if not fp or fp in groups or migrated in groups or normalize_fingerprint(fp) in groups or normalize_fingerprint(migrated) in groups or match_issue_group(fp, groups, rows):
            continue
        if fp.startswith("scorecard|") and not any(row.get("tool") == "scorecard" for row in rows):
            continue
        if issue["number"] in live_canonicals:
            continue
        if any(row["issue"] == issue["number"] for row in plan["mapping"]):
            continue
        if DISMISS_LABEL in issue_labels(issue):
            continue
        api(
            "POST",
            f"https://api.github.com/repos/{repo}/issues/{issue['number']}/comments",
            token,
            {"body": f"Closing: root cause disappeared from the main-branch scan.\n\n{run_url}"},
        )
        api(
            "PATCH",
            f"https://api.github.com/repos/{repo}/issues/{issue['number']}",
            token,
            {"state": "closed", "state_reason": "completed"},
        )
        closed += 1

    return {"created": created, "updated": updated, "closed": closed, "reopened": reopened, "canonical": canonical_numbers}


def repair_plan(issues: list[dict]) -> list[dict]:
    by_number = {issue["number"]: issue for issue in issues if "pull_request" not in issue}
    actions = []
    for canonical, duplicates in REPAIR_CANONICALS.items():
        issue = by_number.get(canonical)
        if issue and issue.get("state") != "open":
            actions.append(
                {
                    "issue": canonical,
                    "action": "repair-reopen",
                    "canonical": canonical,
                    "reason": "Reopening: the earlier sync closed this canonical issue even though the finding is still high or critical.",
                }
            )
        else:
            actions.append({"issue": canonical, "action": "repair-keep", "canonical": canonical})
        for duplicate in duplicates:
            dup = by_number.get(duplicate)
            if dup and dup.get("state") == "open":
                actions.append(
                    {
                        "issue": duplicate,
                        "action": "repair-close-duplicate",
                        "canonical": canonical,
                        "reason": f"Closing as a duplicate of #{canonical}.",
                    }
                )
            else:
                actions.append({"issue": duplicate, "action": "repair-keep-closed", "canonical": canonical})
    return actions


def apply_repair(repo: str, token: str, issues: list[dict], run_url: str) -> dict:
    by_number = {issue["number"]: issue for issue in issues if "pull_request" not in issue}
    reopened = closed = 0
    for row in repair_plan(issues):
        issue = by_number.get(row["issue"])
        if not issue:
            continue
        if row["action"] == "repair-reopen":
            api(
                "PATCH",
                f"https://api.github.com/repos/{repo}/issues/{row['issue']}",
                token,
                {"state": "open"},
            )
            api(
                "POST",
                f"https://api.github.com/repos/{repo}/issues/{row['issue']}/comments",
                token,
                {"body": f"{row['reason']}\n\n{run_url}"},
            )
            reopened += 1
        elif row["action"] == "repair-close-duplicate":
            api(
                "POST",
                f"https://api.github.com/repos/{repo}/issues/{row['issue']}/comments",
                token,
                {"body": f"{row['reason']}\n\n{run_url}"},
            )
            api(
                "PATCH",
                f"https://api.github.com/repos/{repo}/issues/{row['issue']}",
                token,
                {
                    "state": "closed",
                    "state_reason": "not_planned",
                    "labels": sorted(issue_labels(issue) | {DUPLICATE_LABEL, "security"}),
                },
            )
            closed += 1
    return {"repair_reopened": reopened, "repair_closed": closed}


def dry_run_summary(issues: list[dict], groups: dict[str, dict], plan: dict) -> dict:
    """Count the issue actions a non-dry run would take."""
    by_number = {issue["number"]: issue for issue in issues if "pull_request" not in issue}
    created = len([key for key in groups if key not in plan["canonical_for_group"]])
    closed = 0
    reopened = 0
    updated = 0
    close_actions = {"close-duplicate", "close-false-positive", "close-not-gate-high"}
    for row in plan["mapping"]:
        issue = by_number.get(row["issue"])
        if issue and row["action"] in close_actions and issue.get("state") == "open":
            closed += 1
    for key, number in plan["canonical_for_group"].items():
        issue = by_number.get(number)
        if not issue:
            continue
        if issue.get("state") == "closed" and DISMISS_LABEL not in issue_labels(issue):
            reopened += 1
            continue
        if issue.get("state") == "open":
            updated += 1
    return {"created": created, "updated": updated, "closed": closed, "reopened": reopened}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts-dir", required=True)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--run-url", default="")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--repair", action="store_true")
    parser.add_argument("--no-osv", action="store_true")
    parser.add_argument("--baseline", default="security/baseline.json")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if not args.repo:
        raise SystemExit("GITHUB_REPOSITORY is required")
    if not token and not args.dry_run:
        raise SystemExit("GITHUB_TOKEN is required")

    rows = load_artifact_findings(Path(args.artifacts_dir))
    baseline_path = Path(args.baseline)
    if baseline_path.exists():
        for row in json.loads(baseline_path.read_text(encoding="utf-8")).get("findings") or []:
            if is_false_positive(row):
                rows.append(row)
    groups = group_findings(rows, fetch_osv=not args.no_osv)
    issues = paged(f"https://api.github.com/repos/{args.repo}/issues?state=all", token) if token else []
    plan = migration_plan(issues, groups, rows)
    report = {
        "canonical_count": len(groups),
        "groups": sorted(groups),
        "mapping": plan["mapping"],
        "canonical_for_group": plan["canonical_for_group"],
        "repair": repair_plan(issues),
        "path_migration": [{"from": src, "to": dst} for src, dst in PATH_MIGRATIONS],
        **dry_run_summary(issues, groups, plan),
    }
    if args.dry_run:
        print(json.dumps(report, indent=2))
        return 0
    for name, color, desc in [
        ("security", "b60205", "Security finding tracked from CI"),
        ("severity:high", "d93f0b", "High severity security finding"),
        ("severity:critical", "b60205", "Critical severity security finding"),
        ("false-positive", "c5def5", "Dismissed security finding"),
        ("duplicate", "cfd3d7", "Duplicate security finding"),
        ("security-coverage", "fbca04", "Scanner coverage gap"),
    ]:
        ensure_label(args.repo, token, name, color, desc)
    if args.repair:
        repaired = apply_repair(args.repo, token, issues, args.run_url)
        issues = paged(f"https://api.github.com/repos/{args.repo}/issues?state=all", token)
        plan = migration_plan(issues, groups, rows)
        report["mapping"] = plan["mapping"]
        report["canonical_for_group"] = plan["canonical_for_group"]
        report.update(repaired)

    result = apply_plan(args.repo, token, issues, groups, plan, args.run_url, rows)
    report.update(result)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
