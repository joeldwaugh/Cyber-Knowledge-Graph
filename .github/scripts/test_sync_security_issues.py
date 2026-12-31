#!/usr/bin/env python3
"""Unit tests for root-cause issue grouping and migration."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
import importlib.util

SPEC = importlib.util.spec_from_file_location(
    "sync_security_issues",
    Path(__file__).resolve().parent / "sync-security-issues.py",
)
sync = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync)

FIXTURE = Path(__file__).resolve().parents[2] / "security/fixtures/issue-sync"


def load_findings() -> list[dict]:
    return json.loads((FIXTURE / "findings.json").read_text(encoding="utf-8"))


def load_issues() -> list[dict]:
    return json.loads((FIXTURE / "issues.json").read_text(encoding="utf-8"))


class GroupingTests(unittest.TestCase):
    def test_dependency_aliases_collapse_to_one_advisory_each(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        dep = [key for key in groups if key.startswith("dep|examplepkg@1.2.3|")]
        self.assertEqual(len(dep), 2)
        self.assertIn("dep|examplepkg@1.2.3|CVE-2026-1001", groups)
        self.assertEqual(groups["dep|examplepkg@1.2.3|CVE-2026-1001"]["severity"], "critical")

    def test_chmod_lines_and_tools_become_one_issue(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        key = "code|overly-permissive-file|src/thread_chart/export.py|40-42"
        self.assertIn(key, groups)
        self.assertEqual(len(groups[key]["members"]), 4)
        self.assertEqual(groups[key]["tools"], ["bandit", "codeql"])

    def test_medium_findings_and_false_positives_are_not_issues(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        joined = " ".join(groups)
        self.assertNotIn("generic-api-key", joined)
        self.assertNotIn("use-defused-xml-parse", joined)
        self.assertNotIn("mutable-action-tag", joined)
        self.assertNotIn("AZU-0057", joined)
        self.assertNotIn("Pinned-Dependencies", joined)
        self.assertNotIn("PinnedDependencies", joined)

    def test_scorecard_checks_stay_separate(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        self.assertIn("posture|scorecard|Branch-Protection", groups)
        self.assertIn("posture|scorecard|Code-Review", groups)
        self.assertIn("posture|scorecard|Maintained", groups)
        self.assertEqual(sync.scorecard_check_name("BranchProtectionID"), "Branch-Protection")
        self.assertEqual(
            sync.normalize_fingerprint("posture|scorecard|BranchProtectionID"),
            "posture|scorecard|Branch-Protection",
        )

    def test_gate_severity_ignores_medium_even_if_alert_would_be_high(self):
        rows = load_findings()
        rows.append(
            {
                "tool": "semgrep",
                "id": "python.lang.security.audit.dangerous-system-call",
                "path": "src/thread_chart/cli.py",
                "line": 10,
                "severity": "medium",
            }
        )
        groups = sync.group_findings(rows, fetch_osv=False)
        self.assertFalse(any("dangerous-system-call" in key for key in groups))


class MigrationTests(unittest.TestCase):
    def test_mapping_keeps_canonical_and_closes_duplicates_and_false_positives(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        plan = sync.migration_plan(load_issues(), groups, rows)
        by_issue = {row["issue"]: row for row in plan["mapping"]}
        self.assertEqual(plan["expected_canonical_count"], 6)
        self.assertEqual(by_issue[10]["action"], "keep-canonical")
        self.assertEqual(by_issue[11]["action"], "close-duplicate")
        self.assertEqual(by_issue[11]["canonical"], 10)
        self.assertEqual(by_issue[12]["action"], "close-false-positive")
        self.assertEqual(by_issue[13]["action"], "close-not-gate-high")
        self.assertEqual(by_issue[14]["action"], "keep-canonical")
        self.assertEqual(by_issue[15]["action"], "close-duplicate")
        self.assertEqual(by_issue[15]["canonical"], 14)
        self.assertEqual(by_issue[16]["action"], "keep-canonical")

    def test_false_positive_label_is_not_reopened(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = load_issues()
        issues.append(
            {
                "number": 99,
                "state": "closed",
                "labels": [{"name": "false-positive"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|src/thread_chart/export.py|40-42\n",
            }
        )
        plan = sync.migration_plan(issues, groups, rows)
        row = next(item for item in plan["mapping"] if item["issue"] == 99)
        self.assertEqual(row["action"], "keep-closed-false-positive")

    def test_rerun_keeps_canonical_issues_and_is_idempotent(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = [
            {
                "number": 10,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|src/thread_chart/export.py|40-42\n",
            },
            {
                "number": 11,
                "state": "closed",
                "labels": [{"name": "security"}, {"name": "duplicate"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|src/thread_chart/export.py|40-42\n",
            },
            {
                "number": 14,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: dep|examplepkg@1.2.3|CVE-2026-1001\n",
            },
            {
                "number": 15,
                "state": "closed",
                "labels": [{"name": "security"}, {"name": "duplicate"}],
                "body": "security-finding-fingerprint: osv-scanner|GHSA-aaaa-bbbb-cccc|examplepkg==1.2.3|0\n",
            },
            {
                "number": 16,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: posture|scorecard|BranchProtectionID\n",
            },
            {
                "number": 17,
                "state": "closed",
                "labels": [{"name": "security"}, {"name": "duplicate"}],
                "body": "security-finding-fingerprint: posture|scorecard|Branch-Protection\n",
            },
        ]
        first = sync.migration_plan(issues, groups, rows)
        second = sync.migration_plan(issues, groups, rows)
        self.assertEqual(first["mapping"], second["mapping"])
        by_issue = {row["issue"]: row for row in first["mapping"]}
        self.assertEqual(by_issue[10]["action"], "keep-canonical")
        self.assertEqual(by_issue[11]["action"], "keep-closed-duplicate")
        self.assertEqual(by_issue[11]["canonical"], 10)
        self.assertEqual(by_issue[14]["action"], "keep-canonical")
        self.assertEqual(by_issue[15]["action"], "keep-closed-duplicate")
        self.assertEqual(by_issue[15]["canonical"], 14)
        self.assertEqual(by_issue[16]["action"], "keep-canonical")
        self.assertEqual(by_issue[17]["action"], "keep-closed-duplicate")
        self.assertEqual(by_issue[17]["canonical"], 16)
        mutating = {"close-duplicate", "close-not-gate-high", "close-false-positive"}
        self.assertFalse(any(row["action"] in mutating for row in first["mapping"]))
        self.assertEqual(first["canonical_for_group"]["code|overly-permissive-file|src/thread_chart/export.py|40-42"], 10)

    def test_rewritten_fingerprint_is_not_closed_as_not_gate_high(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = [
            {
                "number": 10,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|src/thread_chart/export.py|40-42\n",
            }
        ]
        plan = sync.migration_plan(issues, groups, rows)
        row = next(item for item in plan["mapping"] if item["issue"] == 10)
        self.assertEqual(row["action"], "keep-canonical")
        self.assertNotEqual(row["action"], "close-not-gate-high")

    def test_path_migration_keeps_moved_export_issue(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = [
            {
                "number": 10,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|src/atlas_kg/export.py|40-42\n",
            }
        ]
        plan = sync.migration_plan(issues, groups, rows)
        row = next(item for item in plan["mapping"] if item["issue"] == 10)
        self.assertEqual(row["action"], "keep-canonical")
        self.assertEqual(
            plan["canonical_for_group"]["code|overly-permissive-file|src/thread_chart/export.py|40-42"],
            10,
        )
        summary = sync.dry_run_summary(issues, groups, plan)
        self.assertEqual(summary["created"], len(groups) - 1)
        self.assertEqual(summary["updated"], 1)
        self.assertEqual(summary["closed"], 0)
        self.assertEqual(summary["reopened"], 0)

    def test_close_reason_reports_medium_finding_still_present(self):
        rows = load_findings()
        fp = "semgrep|python.lang.security.use-defused-xml-parse.use-defused-xml-parse|tools/ci_report.py|79"
        self.assertEqual(
            sync.close_reason(fp, rows),
            "the repository gate does not rate this finding high or critical",
        )

    def test_close_reason_reports_missing_path(self):
        reason = sync.close_reason("bandit|B103|src/thread_chart/does-not-exist.py|10", [])
        self.assertEqual(reason, "the path no longer exists: src/thread_chart/does-not-exist.py")

    def test_close_reason_reports_moved_package_path(self):
        reason = sync.close_reason("bandit|B103|src/atlas_kg/export.py|10", [])
        self.assertIn("moved from src/atlas_kg/export.py", reason)
        self.assertIn("src/thread_chart/export.py", reason)

    def test_close_reason_reports_disappeared_root_cause(self):
        reason = sync.close_reason("bandit|B103|tools/ci_report.py|999", [])
        self.assertEqual(reason, "the root cause disappeared from the main-branch scan")


if __name__ == "__main__":
    unittest.main()
