"""`prism findings` and `prism triage`: the CLI side of finding management, sharing the UI's triage store."""
import csv
import io
import json
import unittest

from prism import service
from prism.storage import triage
from tests.helpers import copy_fixture, isolated_home
from tests.integration.test_history_and_rerun import cli


class FindingsCli(unittest.TestCase):
    def test_list_filter_and_export(self):
        with isolated_home() as tmp:
            report = service.scan(copy_fixture("broad-workflow", tmp))
            run_id = report["run_id"]
            code, out, err = cli("findings", run_id)
            self.assertEqual(code, 0)
            self.assertIn(f"2 of 2 review items (2 findings) in run {run_id}", err)
            self.assertIn(".github/workflows/deploy.yml:3", out)
            self.assertIn("By folder (narrow with --hide FOLDER): .github/ 2", err)

            code, out, err = cli("findings", run_id, "--search", "job 'deploy'", "--detail")
            self.assertIn("1 of 2 review items", err)
            self.assertIn("Job 'deploy' declares `permissions: write-all`", out)
            self.assertIn("key: ", out)

            self.assertIn("0 of 2 review items", cli("findings", run_id, "--hide", ".github")[2])
            self.assertIn("0 of 2 review items", cli("findings", run_id, "--priority", "low")[2])

            rows = list(csv.DictReader(io.StringIO(cli("findings", run_id, "--format", "csv")[1])))
            self.assertEqual([r["id"] for r in rows], ["1", "2"])
            self.assertEqual(json.loads(cli("findings", run_id, "--format", "json", "--limit", "1")[1])[0]["id"], 1)

            code, _, err = cli("findings", run_id, "--check", "code.nothing")
            self.assertEqual(code, 4)
            self.assertIn("Unknown check: code.nothing", err)

    def test_triage_by_number_key_and_filter_shares_the_ui_store(self):
        with isolated_home() as tmp:
            report = service.scan(copy_fixture("broad-workflow", tmp))
            run_id, project_id = report["run_id"], report["project"]["id"]
            first, second = report["findings"]

            code, out, _ = cli("triage", run_id, "1", "--set", "accepted-risk", "--note", "build job only")
            self.assertEqual(code, 0)
            self.assertIn("Marked 1 review item(s) as accepted risk", out)
            self.assertEqual(triage.load(project_id)[first["key"]],
                             {**triage.load(project_id)[first["key"]], "status": "accepted risk",
                              "note": "build job only"})

            self.assertEqual(cli("triage", run_id, second["key"][:8], "--set", "in progress")[0], 0)
            self.assertEqual(triage.load(project_id)[second["key"]]["status"], "in progress")

            code, out, _ = cli("triage", run_id, "--search", "write-all", "--all-matching", "--set", "false-positive")
            self.assertIn("Marked 2 review item(s) as false positive", out)
            self.assertEqual(triage.load(project_id)[first["key"]]["note"], "build job only")
            self.assertIn("2 of 2 review items", cli("findings", run_id, "--status", "false-positive")[2])
            self.assertEqual(service.read(run_id)["decision"], "BLOCK")

    def test_triage_refuses_ambiguous_requests(self):
        with isolated_home() as tmp:
            run_id = service.scan(copy_fixture("broad-workflow", tmp))["run_id"]
            for args, message in [
                    (("--set", "open"), "Name the findings to triage"),
                    (("--check", "gha.permissions", "--set", "open"), "only together with --all-matching"),
                    (("1", "--all-matching", "--set", "open"), "not both"),
                    (("9", "--set", "open"), "has review items 1 to 2"),
                    (("abc", "--set", "open"), "does not identify exactly one review item"),
                    (("1", "--set", "done"), "Unknown triage status: done")]:
                code, _, err = cli("triage", run_id, *args)
                self.assertEqual(code, 4, args)
                self.assertIn(message, err)


if __name__ == "__main__":
    unittest.main()
