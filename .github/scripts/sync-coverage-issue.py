#!/usr/bin/env python3
"""Open or update one security-coverage issue when the language guard fails."""
from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.parse
import urllib.request

MARKER = "security-coverage-fingerprint: language-coverage"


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
            "User-Agent": "atlas-kg-language-coverage",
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


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", required=True)
    parser.add_argument("--run-url", default="")
    args = parser.parse_args()

    report = json.loads(open(args.report, encoding="utf-8").read())
    missing = report.get("missing") or []
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if not repo or not token:
        raise SystemExit("GITHUB_REPOSITORY and GITHUB_TOKEN are required")

    status, issues = api(
        "GET",
        f"https://api.github.com/repos/{repo}/issues?state=all&labels=security-coverage&per_page=100",
        token,
    )
    if status >= 400:
        raise SystemExit(f"list issues failed: {issues}")
    existing = None
    for issue in issues or []:
        if "pull_request" in issue:
            continue
        if MARKER in (issue.get("body") or ""):
            existing = issue
            break

    if not missing:
        if existing:
            labels = [label.get("name") for label in existing.get("labels") or [] if label.get("name")]
            ignored = [str(name) for name in report.get("ignored_linguist") or []]
            body = existing.get("body") or ""
            fixture_only = any(f"`{name}`" in body for name in ignored)
            if existing.get("state") == "open" or (fixture_only and "false-positive" not in labels):
                if fixture_only:
                    reason = (
                        "False positive: GitHub linguist reported "
                        + ", ".join(ignored)
                        + " from files that exist only under an ignored fixture path."
                    )
                    close_labels = ["security", "security-coverage", "false-positive"]
                else:
                    reason = "Closing: language coverage map matches the detected languages."
                    close_labels = ["security", "security-coverage"]
                api(
                    "POST",
                    f"https://api.github.com/repos/{repo}/issues/{existing['number']}/comments",
                    token,
                    {"body": f"{reason}\n\n{args.run_url}"},
                )
                api(
                    "PATCH",
                    f"https://api.github.com/repos/{repo}/issues/{existing['number']}",
                    token,
                    {"state": "closed", "state_reason": "completed", "labels": close_labels},
                )
        return 0

    lines = [
        MARKER,
        "",
        "The language coverage guard found languages or manifests with no coverage-map entry.",
        "",
    ]
    for row in missing:
        lines.append(f"- {row['kind']} `{row['name']}`: {row['hint']}")
        for path in row.get("paths") or []:
            lines.append(f"  - `{path}`")
    if args.run_url:
        lines.extend(["", f"Scan: {args.run_url}"])
    body = "\n".join(lines) + "\n"
    title = "Security coverage gap: unmapped language or manifest"
    if existing is None:
        api(
            "POST",
            f"https://api.github.com/repos/{repo}/labels",
            token,
            {"name": "security-coverage", "color": "fbca04", "description": "Scanner coverage gap"},
        )
        status, payload = api(
            "POST",
            f"https://api.github.com/repos/{repo}/issues",
            token,
            {"title": title, "body": body, "labels": ["security", "security-coverage"]},
        )
        if status >= 400:
            raise SystemExit(f"create coverage issue failed: {payload}")
        return 0
    api(
        "PATCH",
        f"https://api.github.com/repos/{repo}/issues/{existing['number']}",
        token,
        {"state": "open", "title": title, "body": body, "labels": ["security", "security-coverage"]},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
