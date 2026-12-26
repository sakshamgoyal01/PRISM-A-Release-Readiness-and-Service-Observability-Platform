import random
import unittest

from prism.contracts import groups
from prism.contracts.report import upgrade
from prism.scan.coordinator import CHECK_IDS

WORKFLOW = ".github/workflows/deploy.yml"


def native(job, line, key=None, rule="gha.permissions.write-all", severity="HIGH", priority="high"):
    return dict(key=key or f"native-{job}", check="gha.permissions", tool="prism-native", rule=rule,
                rule_version="prism-native@1/gha.permissions@1", title="Job token declared with write-all permissions",
                priority=priority, severity=severity, target=WORKFLOW, file=WORKFLOW, line=line, job=job,
                evidence=f"Job '{job}' declares permissions: write-all", unknowns=[])


def taudit(job, grant="write-all", key=None, jobs=None):
    return dict(key=key or f"taudit-{job}", check="pipelines.taudit", tool="taudit", rule="over_privileged_identity",
                rule_version="taudit@1.3.3/pipelines.taudit@1", title="over privileged identity", priority="high",
                severity="HIGH", target=WORKFLOW, file=WORKFLOW, line=None, job=job, jobs=jobs or [job], grant=grant,
                provider="github-actions", evidence=f"GITHUB_TOKEN ({job}) has broad scope", unknowns=[])


def check(check_id, state="complete", outcome="findings", reason=None, targets=()):
    return dict(id=check_id, state=state, outcome=outcome, reason=reason, targets=list(targets))


CHECKS = [check("gha.permissions"), check("pipelines.taudit", targets=[dict(id=WORKFLOW, state="complete")])]


class Equivalence(unittest.TestCase):
    def test_two_sources_for_the_same_job_are_one_item(self):
        item, = groups.build([native("deploy", 8), taudit("deploy")], CHECKS)
        self.assertEqual(item["members"], ["native-deploy", "taudit-deploy"])
        self.assertEqual([s["tool"] for s in item["sources"]], ["prism-native", "taudit"])
        self.assertEqual(item["equivalence"], "github-token-write-all")
        self.assertEqual(item["component"]["label"], f"{WORKFLOW}#deploy")
        self.assertEqual((item["priority"], item["confidence"]), ("high", "high"))
        self.assertIn("corroborated by taudit over_privileged_identity", item["rationale"])
        self.assertEqual(item["line"], 8)
        self.assertEqual(item["missing_evidence"], [])

    def test_key_is_stable_and_independent_of_membership_and_order(self):
        both = groups.build([taudit("deploy"), native("deploy", 8)], CHECKS)[0]["key"]
        native_only = groups.build([native("deploy", 9, key="other-key")], CHECKS)[0]["key"]
        self.assertEqual(both, native_only)
        self.assertEqual(both, groups.group_key("github-token-write-all",
                                                dict(kind="workflow-job", file=WORKFLOW, job="deploy")))

    def test_distinct_components_and_similar_issues_stay_separate(self):
        findings = [native("deploy", 8), taudit("deploy"), native("publish", 13), taudit("publish"),
                    taudit("lint", grant="{ contents: write }"),
                    native("lint", 19, rule="gha.permissions.write-scope", severity="MEDIUM", priority="medium"),
                    taudit(None, key="taudit-workflow", jobs=["build", "deploy"])]
        items = groups.build(findings, CHECKS)
        members = sorted(tuple(i["members"]) for i in items)
        self.assertIn(("native-deploy", "taudit-deploy"), members)
        self.assertIn(("native-publish", "taudit-publish"), members)
        for single in ("taudit-lint", "native-lint", "taudit-workflow"):
            self.assertIn((single,), members)
        self.assertEqual(len(items), 5)

    def test_same_rule_and_severity_in_different_files_are_not_grouped(self):
        a = dict(key="s1", check="code.sast", tool="semgrep", rule="r", priority="high", severity="ERROR",
                 file="a.py", target="a.py", line=3, title="t", evidence="e")
        b = dict(a, key="s2", file="b.py", target="b.py")
        self.assertEqual(len(groups.build([a, b], [])), 2)

    def test_a_missing_counterpart_is_visible_and_does_not_raise_confidence(self):
        cases = {
            "missing-tool": (check("pipelines.taudit", state="missing-tool", outcome="incomplete",
                                   reason="taudit was not found"), "could not corroborate this: taudit was not found"),
            "not run": (None, "was not run"),
            "ran, not reported": (check("pipelines.taudit", targets=[dict(id=WORKFLOW, state="complete")]),
                                  "did not report job 'deploy'"),
        }
        for name, (counterpart, fragment) in cases.items():
            with self.subTest(case=name):
                checks = [check("gha.permissions")] + ([counterpart] if counterpart else [])
                item, = groups.build([native("deploy", 8)], checks)
                self.assertEqual(item["confidence"], "medium")
                self.assertTrue(any(fragment in m for m in item["missing_evidence"]), item["missing_evidence"])

    def test_partial_coverage_lowers_confidence(self):
        sast = dict(key="s1", check="code.sast", tool="semgrep", rule="r", priority="high", severity="ERROR",
                    file="a.py", target="a.py", line=3, title="t", evidence="e")
        checks = [check("code.sast", state="partial", targets=[dict(id="a.py", state="partial", reason="parse error")])]
        item, = groups.build([sast], checks)
        self.assertEqual(item["confidence"], "low")
        self.assertIn("parse error", item["confidence_reason"])

    def test_single_source_without_location_is_low_confidence(self):
        item, = groups.build([taudit("lint", grant="{ contents: write }")], CHECKS)
        self.assertEqual(item["confidence"], "low")
        self.assertTrue(any("line" in m for m in item["missing_evidence"]))


class Ordering(unittest.TestCase):
    def test_shared_order_and_tie_breaks(self):
        dep = dict(key="d1", check="code.dependencies", tool="trivy", rule="CVE-1", priority="high",
                   severity="CRITICAL", file="requirements.txt", target="requirements.txt", package="PyYAML",
                   installed="5.3", title="t", evidence="e")
        sast = dict(key="s1", check="code.sast", tool="semgrep", rule="r", priority="high", severity="ERROR",
                    file="app.py", target="app.py", line=9, title="t", evidence="e")
        secret = dict(key="k1", check="code.secrets", tool="gitleaks", rule="github-pat", priority="high",
                      severity="HIGH", file="settings.py", target="settings.py", line=3, title="t", evidence="e")
        lint = taudit("lint", grant="{ contents: write }")
        scope = native("lint", 19, rule="gha.permissions.write-scope", severity="MEDIUM", priority="medium")
        findings = [native("publish", 13), taudit("publish"), native("deploy", 8), taudit("deploy"),
                    dep, sast, secret, lint, scope]
        expected = None
        for seed in range(5):
            random.Random(seed).shuffle(findings)
            order = [tuple(i["members"]) for i in groups.build(findings, CHECKS)]
            expected = expected or order
            self.assertEqual(order, expected)
        self.assertEqual(expected, [("native-deploy", "taudit-deploy"), ("native-publish", "taudit-publish"),
                                    ("d1",), ("s1",), ("k1",), ("taudit-lint",), ("native-lint",)])

    def test_line_numbers_compare_numerically(self):
        a, b = native("a", 9, key="a"), native("b", 10, key="b")
        self.assertEqual([i["line"] for i in groups.build([b, a], [check("gha.permissions")])], [9, 10])

    def test_check_order_matches_the_coordinator(self):
        self.assertEqual(groups.CHECK_ORDER, CHECK_IDS)


class EarlierReports(unittest.TestCase):
    def test_reports_without_review_items_get_derived_items(self):
        report = dict(schema="prism.report.v3", run_id="r", findings=[native("deploy", 8), taudit("deploy")],
                      checks=CHECKS, project={})
        view = upgrade(report)
        self.assertTrue(view["review_items_derived"])
        self.assertEqual(len(view["review_items"]), 1)
        self.assertNotIn("review_items", report)



class PackageIdentity(unittest.TestCase):
    def test_same_advisory_on_two_installed_versions_can_be_triaged_independently(self):
        from prism import findings
        from prism.scan.checks import Check
        from prism.storage import triage
        from tests.helpers import isolated_home

        check = Check("code.dependencies", "code", "Dependencies", "3", "trivy", tool_version="0.77.0")
        for version in ("1.1", "1.2"):
            check.finding("example-advisory", "package-lock.json", "pkg=example;path=", "high", "example issue",
                          "affected package", file="package-lock.json", severity="HIGH", package="example",
                          installed=version)
        first, second = groups.build(check.findings, [check.finish()])
        self.assertNotEqual(first["key"], second["key"])
        with isolated_home():
            findings.set_status("project", [first], "accepted risk", "temporary exception")
            saved = triage.load("project")
            self.assertEqual(findings.status_of(first, saved), "accepted risk")
            self.assertEqual(findings.status_of(second, saved), "open")


if __name__ == "__main__":
    unittest.main()
