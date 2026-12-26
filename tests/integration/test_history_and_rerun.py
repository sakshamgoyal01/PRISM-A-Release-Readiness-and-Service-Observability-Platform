"""B4: local history, terminal-to-UI run identity, and verified reruns."""
import io
import json
import os
import stat
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from prism import service
from prism.cli.main import main
from prism.storage import runs
from tests.helpers import copy_fixture, isolated_home

WORKFLOW = Path(".github/workflows/deploy.yml")


def cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class History(unittest.TestCase):
    def test_atomic_private_save_and_reopen(self):
        with isolated_home() as tmp:
            repo = copy_fixture("verify-fix", tmp)
            report = service.scan(repo)
            path = runs.home() / "runs" / report["run_id"] / "report.json"
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in path.parent.iterdir()], ["report.json"])
            self.assertEqual(service.read(report["run_id"]), report)
            self.assertEqual(service.list_runs()[0]["run_id"], report["run_id"])

    def test_failed_write_leaves_no_partial_report(self):
        with isolated_home() as tmp:
            repo = copy_fixture("clean", tmp)
            with mock.patch("prism.storage.runs.json.dump", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    service.scan(repo)
            leftovers = list((runs.home() / "runs").rglob("*"))
            self.assertFalse([p for p in leftovers if p.is_file()], leftovers)

    def test_invalid_ids_and_data_folder_are_rejected(self):
        with isolated_home() as tmp:
            for bad in ("../etc", "A" * 32, ""):
                with self.assertRaises(ValueError):
                    service.read(bad)
            runs.home().mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "data folder"):
                service.scan(runs.home())
            with self.assertRaisesRegex(ValueError, "data folder"):
                service.scan(tmp)

    def test_legacy_prototype_report_opens_read_only(self):
        with isolated_home():
            legacy = runs.home() / "runs" / ("b" * 32)
            legacy.mkdir(parents=True)
            (legacy / "report.json").write_text(json.dumps(dict(
                schema=1, id="b" * 32, created="2026-01-01T00:00:00+00:00", decision="PASS", counts={},
                incomplete=[], findings=[])))
            code, out, _ = cli("show", "b" * 32)
            self.assertEqual(code, 0)
            self.assertIn("Earlier report format", out)
            with self.assertRaisesRegex(ValueError, "earlier PRISM format"):
                service.rerun("b" * 32)


class VerifiedRerun(unittest.TestCase):
    """The three outcomes required by the blueprint, each against the original baseline."""

    def setUp(self):
        self.home = isolated_home()
        tmp = self.home.__enter__()
        self.repo = copy_fixture("verify-fix", tmp)
        self.path = self.repo / WORKFLOW
        self.original = self.path.read_text()
        code, out, _ = cli("scan", str(self.repo), "--json")
        self.assertEqual(code, 2)
        self.baseline = json.loads(out)
        self.finding, = self.baseline["findings"]

    def tearDown(self):
        self.path.chmod(0o644)
        self.home.__exit__(None, None, None)

    def rerun_status(self, expected_exit):
        code, out, _ = cli("scan", str(self.repo), "--baseline", self.baseline["run_id"], "--json")
        self.assertEqual(code, expected_exit)
        report = json.loads(out)
        self.assertEqual(report["baseline_run_id"], self.baseline["run_id"])
        self.assertEqual(service.read(report["run_id"])["comparison"], report["comparison"])
        entry = next(e for e in report["comparison"]["findings"] if e["key"] == self.finding["key"])
        return entry, report

    def test_line_move_keeps_identity(self):
        self.path.write_text("# moved down by two lines\n\n" + self.original)
        entry, report = self.rerun_status(2)
        self.assertEqual((entry["status"], entry["baseline_line"], entry["current_line"]), ("persistent", 8, 10))
        self.assertEqual(report["comparison"]["summary"], dict(new=0, persistent=1, resolved=0, unverified=0))

    def test_corrected_configuration_resolves(self):
        self.path.write_text(self.original.replace("permissions: write-all", "permissions:\n      contents: read"))
        entry, report = self.rerun_status(0)
        self.assertEqual(entry["status"], "resolved")
        self.assertEqual(report["decision"], "PASS")

    def test_lost_coverage_is_unverified(self):
        self.path.chmod(0)
        if os.access(self.path, os.R_OK):
            self.skipTest("running with privileges that bypass file permissions")
        entry, report = self.rerun_status(3)
        self.assertEqual(entry["status"], "unverified")
        self.assertIn("could not check", entry["reason"])
        self.assertEqual(report["decision"], "INCOMPLETE")

    def test_malformed_edit_is_unverified(self):
        self.path.write_text(self.original.replace("permissions: write-all", "permissions: [write-all"))
        entry, _ = self.rerun_status(3)
        self.assertEqual(entry["status"], "unverified")

    def test_unresolvable_declarations_are_unverified(self):
        cases = {
            "invalid level": self.original.replace("permissions: write-all", "permissions: {id-token: read}"),
            "unknown scope": self.original.replace("permissions: write-all", "permissions: {local-canary-path: read}"),
            "empty jobs": "on: push\njobs: {}\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.path.write_text(text)
                entry, report = self.rerun_status(3)
                self.assertEqual(entry["status"], "unverified")
                self.assertEqual(report["decision"], "INCOMPLETE")
                self.assertEqual(report["comparison"]["summary"]["resolved"], 0)

    def test_independent_job_keeps_verified_result(self):
        self.path.write_text(self.original + "  sign:\n    runs-on: ubuntu-latest\n    permissions: {id-token: read}\n"
                                             "    steps: [{run: ./sign.sh}]\n")
        entry, report = self.rerun_status(2)
        self.assertEqual(entry["status"], "persistent")
        self.assertEqual(report["coverage"]["state"], "partial")
        jobs = {j["job"]: j["state"] for j in report["coverage"]["files"][0]["jobs"]}
        self.assertEqual(jobs, {"deploy": "resolved", "sign": "unsupported"})

    def test_rerun_and_compare_commands(self):
        self.path.write_text(self.original.replace("write-all", "read-all"))
        code, out, _ = cli("rerun", self.baseline["run_id"])
        self.assertEqual(code, 0)
        self.assertIn("RESOLVED", out)
        rerun_id = service.list_runs()[0]["run_id"]
        code, out, _ = cli("compare", self.baseline["run_id"], rerun_id, "--json")
        self.assertEqual(json.loads(out)["summary"]["resolved"], 1)


class CommandLine(unittest.TestCase):
    def test_exit_codes_and_errors(self):
        with isolated_home() as tmp:
            for name, code in (("clean", 0), ("job-override", 1), ("broad-workflow", 2), ("malformed-yaml", 3)):
                with self.subTest(name=name):
                    self.assertEqual(cli("scan", str(copy_fixture(name, tmp)))[0], code)
            self.assertEqual(cli("scan", str(Path(tmp) / "missing"))[0], 4)
            self.assertEqual(cli("show", "0" * 32)[0], 4)
            code, out, _ = cli("runs")
            self.assertEqual((code, len(out.splitlines())), (0, 4))

    def test_human_output_names_job_file_line_and_unknowns(self):
        with isolated_home() as tmp:
            _, out, _ = cli("scan", str(copy_fixture("unsupported-context", tmp)))
            self.assertIn(".github/workflows/deploy.yml:8", out)
            self.assertIn("Job 'shared' requests `id-token: write`", out)
            self.assertIn("UNKNOWN   .github/workflows/deploy.yml job 'dynamic'", out)
            self.assertIn("Open saved run: PRISM_HOME=", out)

    def test_recommend_without_key_keeps_scanning_available(self):
        with isolated_home() as tmp:
            _, out, _ = cli("scan", str(copy_fixture("job-override", tmp)), "--json")
            run_id = json.loads(out)["run_id"]
            with mock.patch("prism.advice.providers.build_opener") as opener:
                code, _, err = cli("recommend", run_id, "--provider", "anthropic", "--model", "m")
            opener.assert_not_called()
            self.assertEqual(code, 4)
            self.assertIn("No API key configured for the selected provider. Recommendations and solutions cannot "
                          "be generated.", err)
            self.assertEqual(cli("rerun", run_id)[0], 1)

    def test_recommend_preview_then_approved_send(self):
        with isolated_home() as tmp, mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
            _, out, _ = cli("scan", str(copy_fixture("job-override", tmp)), "--json")
            run_id = json.loads(out)["run_id"]
            with mock.patch("prism.advice.providers.build_opener") as opener:
                code, preview, _ = cli("recommend", run_id, "--provider", "openai", "--model", "m")
                opener.assert_not_called()
            self.assertEqual(code, 0)
            self.assertIn("Nothing has been sent", preview)
            token = preview.split("Approval token: ")[1].split()[0]
            code, _, err = cli("recommend", run_id, "--provider", "openai", "--model", "m", "--send")
            self.assertEqual(code, 4)
            self.assertIn("not approved", err)
            with mock.patch("prism.advice.providers.recommend", return_value="Use packages: read.") as send:
                code, out, _ = cli("recommend", run_id, "--provider", "openai", "--model", "m", "--send",
                                   "--approve", token)
            self.assertEqual(code, 0)
            self.assertEqual(send.call_args.kwargs["approved_token"], token)
            self.assertIn("AI suggestions (not verified", out)


if __name__ == "__main__":
    unittest.main()
