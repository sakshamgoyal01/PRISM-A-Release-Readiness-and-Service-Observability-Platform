import unittest

from prism.contracts import report
from prism.contracts.compare import compare


def finding(priority="medium", key="k1", **extra):
    return dict(dict(key=key, rule="gha.permissions.write-scope", rule_version="1", priority=priority,
                     file=".github/workflows/ci.yml", line=5, job="a", scope="contents"), **extra)


def coverage(*states, gaps=()):
    files = [dict(path=f"f{i}.yml", state=s, jobs=[]) for i, s in enumerate(states)]
    return dict(state=report.coverage_state(files) if not gaps else "partial", files=files, gaps=list(gaps))


class DecisionPrecedence(unittest.TestCase):
    def test_order(self):
        self.assertEqual(report.decide([finding("high")], coverage("failed"))[0], "BLOCK")
        self.assertIn("coverage is failed", report.decide([finding("high")], coverage("failed"))[1])
        self.assertEqual(report.decide([finding()], coverage("complete", "partial"))[0], "INCOMPLETE")
        self.assertEqual(report.decide([], coverage())[0], "INCOMPLETE")
        self.assertEqual(report.decide([finding()], coverage("complete"))[0], "REVIEW")
        self.assertEqual(report.decide([], coverage("complete"))[0], "PASS")
        self.assertEqual(report.decide([], coverage("complete", gaps=["x"]))[0], "INCOMPLETE")

    def test_coverage_state(self):
        self.assertEqual(report.coverage_state([]), "empty")
        self.assertEqual(report.coverage_state([dict(state="skipped")]), "failed")
        self.assertEqual(report.coverage_state([dict(state="complete"), dict(state="failed")]), "partial")


class FindingIdentity(unittest.TestCase):
    def test_independent_of_line_and_message(self):
        key = report.finding_key("gha.permissions.write-all", ".github/workflows/ci.yml", "job=deploy")
        self.assertEqual(len(key), 32)
        self.assertEqual(key, report.finding_key("gha.permissions.write-all", ".github\\workflows\\ci.yml",
                                                 "job=deploy"))
        self.assertNotEqual(key, report.finding_key("gha.permissions.write-all", ".github/workflows/ci.yml",
                                                    "job=build"))


class LegacyReports(unittest.TestCase):
    def test_historical_zip_uses_already_redacted_locator_on_read(self):
        raw_path = "/example/sensitive-filename.zip"
        safe_path = "/example/[REDACTED].zip"
        saved = dict(schema=report.SCHEMA, findings=[], project=dict(root=raw_path,
                     input=dict(kind="zip", path=safe_path)), notes=[f"{raw_path}!/member"])
        view = report.upgrade(saved)
        self.assertEqual(view["project"]["root"], safe_path)
        self.assertTrue(view["project"]["input"]["path_redacted"])
        self.assertEqual(view["notes"], [f"{safe_path}!/member"])
        self.assertEqual(saved["project"]["root"], raw_path)
        self.assertNotIn("path_redacted", saved["project"]["input"])

    def test_prototype_report_upgrades_on_read(self):
        legacy = dict(schema=1, id="a" * 32, created="2026-12-24T00:00:00+00:00", decision="REVIEW",
                      counts={}, incomplete=[], findings=[dict(rule="workflow.write-all", priority="review",
                                                              file="ci.yml", line=2, evidence="write-all")])
        view = report.upgrade(legacy)
        self.assertEqual((view["schema"], view["source_schema"], view["run_id"]), (report.SCHEMA, 1, "a" * 32))
        self.assertEqual(view["findings"][0]["line"], 2)
        with self.assertRaises(ValueError):
            report.upgrade(dict(schema=99))


def run(run_id, findings, files, project="p", rules=None, head=None):
    checkout = dict(device=1, inode=sum(map(ord, project)), created=None)
    return dict(schema=report.SCHEMA, run_id=run_id, scope=dict(checks=["c"]),
                project=dict(id=project, root=None, checkout=checkout,
                             revision=dict(git=head, git_state="read" if head else "absent")),
                scanner=dict(rules=rules or {"gha.permissions.write-scope": "1"}),
                checks=[dict(id="gha.permissions", state="complete", outcome="findings", targets=[])],
                findings=findings, coverage=dict(files=files))


class Comparison(unittest.TestCase):
    complete = [dict(path=".github/workflows/ci.yml", state="complete", jobs=[dict(job="a", state="resolved")])]

    def test_outcomes(self):
        base = run("b", [finding(key="moved"), finding(key="fixed", scope="packages")], self.complete)
        rerun = run("r", [finding(key="moved", line=9), finding(key="added", scope="pages")], self.complete)
        statuses = {e["key"]: e["status"] for e in compare(base, rerun)["findings"]}
        self.assertEqual(statuses, dict(moved="persistent", fixed="resolved", added="new"))

    def test_lost_coverage_is_unverified(self):
        base = run("b", [finding()], self.complete)
        for files, expected in [
            ([dict(path=".github/workflows/ci.yml", state="failed", reason="unreadable", jobs=[])], "could not check"),
            ([], "was not present"),
            ([dict(path=".github/workflows/ci.yml", state="partial",
                   jobs=[dict(job="a", state="unsupported", reason="expr")])], "could not resolve"),
            ([dict(path=".github/workflows/ci.yml", state="complete",
                   jobs=[dict(job="a", state="default-unknown")])], "repository default"),
            ([dict(path=".github/workflows/ci.yml", state="partial", jobs=[])], "partially checked"),
            ([dict(path=".github/workflows/ci.yml", state="partial", file_gaps=["several YAML documents"],
                   jobs=[dict(job="a", state="resolved")])], "did not examine all of"),
        ]:
            with self.subTest(expected=expected):
                entry, = compare(base, run("r", [], files))["findings"]
                self.assertEqual(entry["status"], "unverified")
                self.assertIn(expected, entry["reason"])

    def test_incompatible_runs_and_rule_changes(self):
        base = run("b", [finding()], self.complete)
        other = compare(base, run("r", [], self.complete, project="q"))
        self.assertFalse(other["comparable"])
        self.assertEqual(other["findings"][0]["status"], "unverified")
        self.assertIn("different checkout", other["findings"][0]["reason"])
        legacy = dict(base, project=dict(id="p", root=None, revision=dict(git=None)))
        self.assertIn("without a repository identity", compare(legacy, run("r", [], self.complete))
                      ["findings"][0]["reason"])
        for base_head, head in (("a" * 40, None), (None, "b" * 40), ("a" * 40, "b" * 40)):
            with self.subTest(base_head=base_head, head=head):
                entry, = compare(run("b", [finding()], self.complete, head=base_head),
                                 run("r", [], self.complete, head=head))["findings"]
                self.assertEqual(entry["status"], "unverified")
        unreadable = run("r", [], self.complete)
        unreadable["project"]["revision"].update(git_state="unreadable", git_reason=".git is a file")
        entry, = compare(run("b", [finding()], self.complete), unreadable)["findings"]
        self.assertEqual(entry["status"], "unverified")
        self.assertIn("Git metadata PRISM cannot read", entry["reason"])
        missing_state = run("b", [finding()], self.complete)
        del missing_state["project"]["revision"]["git_state"]
        self.assertIn("without its Git state", compare(missing_state, run("r", [], self.complete))
                      ["findings"][0]["reason"])
        symbolic = "ref: refs/heads/primary"
        entry, = compare(run("b", [finding()], self.complete, head=symbolic),
                         run("r", [], self.complete, head=symbolic))["findings"]
        self.assertEqual(entry["status"], "unverified")
        self.assertIn("not a validated commit ID", entry["reason"])
        same, = compare(run("b", [finding()], self.complete, head="a" * 40),
                        run("r", [], self.complete, head="a" * 40))["findings"]
        self.assertEqual(same["status"], "resolved")
        changed = compare(base, run("r", [], self.complete, rules={"gha.permissions.write-scope": "2"}))
        self.assertIn("changed version", changed["findings"][0]["reason"])


if __name__ == "__main__":
    unittest.main()
