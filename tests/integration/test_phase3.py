import json
import shutil
import subprocess
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest

from prism import service
import prism.ui
from tests.helpers import REPO, isolated_home

FIX = REPO / "fixtures" / "phase3"
FILE = ".github/workflows/build.yml"
EXPIRY = "2027-01-01T00:00:00Z"
BEFORE = "2026-12-31T23:59:59Z"


class PolicyCases(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(isolated_home())
        self.repo = self.tmp / "repo"
        self.commit = subprocess.check_output(["sh", str(FIX / "make-repo.sh"), self.repo], text=True).strip()
        self.assertEqual(self.commit, "46cd04d4be4c99b502a0608853bebcc0eefe47ae")

    def scan(self, source=None, **options):
        args = dict(policy=FIX / "policy.json", environment="production", evaluated_at=EXPIRY,
                    checks=["gha.references"])
        args.update(options)
        return service.scan(source or self.repo, **args)

    def test_exact_snapshot_spelling_for_actions_and_scripts(self):
        baseline = self.scan()
        # Change one path component at a time. Use a distinct intermediate name so
        # a case-insensitive volume also records the requested directory entry.
        action = self.repo / "Actions/build/action.yml"
        action.parent.mkdir(parents=True)
        action.write_text("name: fixture\n")
        script = self.repo / "tools/check.sh"
        script.rename(script.with_name("temp"))
        script.with_name("temp").rename(script.with_name("Check.sh"))

        def check_inputs(rules):
            folder = self.scan(baseline_run_id=baseline["run_id"])
            archive = shutil.make_archive(str(self.tmp / "snapshot"), "zip", self.repo)
            zipped = self.scan(archive)
            for report in (folder, zipped):
                self.assertEqual(report["decision"], "BLOCK" if rules else "PASS")
                self.assertEqual(report["coverage"]["state"], "complete")
                self.assertEqual({f["rule"] for f in report["findings"]}, rules)
            self.assertEqual(folder["checks"][0]["scope"], zipped["checks"][0]["scope"])
            status = "persistent" if "missing-action" in rules else "resolved"
            self.assertEqual(folder["comparison"]["summary"][status], 1)

        check_inputs({"missing-action", "missing-script"})
        (self.repo / "Actions").rename(self.repo / "temp")
        (self.repo / "temp").rename(self.repo / "actions")
        exact = self.repo / "actions/build/action.yml"
        exact.rename(exact.with_name("temp"))
        exact.with_name("temp").rename(exact.with_name("Action.yml"))
        check_inputs({"missing-action", "missing-script"})
        exact.with_name("Action.yml").rename(exact.with_name("temp"))
        exact.with_name("temp").rename(exact)
        script.with_name("Check.sh").rename(script.with_name("temp"))
        script.with_name("temp").rename(script)
        check_inputs(set())

    def test_clock_policy_and_parity(self):
        before = self.scan(evaluated_at=BEFORE)
        self.assertEqual(before["decision"], "PASS")
        self.assertEqual(before["policy"]["outcomes"][0]["effect"], "WAIVED")
        base = service.rerun(before["run_id"], evaluated_at=EXPIRY)
        self.assertEqual(base["decision"], "BLOCK")
        self.assertEqual(base["coverage"]["state"], "complete")
        self.assertEqual(base["comparison"]["summary"]["persistent"], 1)
        self.assertEqual(base["policy"]["outcomes"][0]["waivers"][0]["status"], "expired")
        change, = base["comparison"]["policy_decisions"]["changed_outcomes"]
        self.assertEqual((change["before"]["effect"], change["after"]["effect"]), ("WAIVED", "BLOCK"))
        self.assertEqual(base["findings"][0]["line"], 9)
        refs = base["checks"][0]["scope"]["references"]
        self.assertEqual((refs[1]["state"], refs[1]["line"], refs[1]["target"]), ("present", 12, "tools/check.sh"))
        archive = shutil.make_archive(str(self.tmp / "snapshot"), "zip", FIX / "tree")
        zipped = self.scan(archive, snapshot=base["project"]["revision"]["snapshot"])
        for key in ["policy", "findings", "coverage", "decision"]:
            self.assertEqual(base[key], zipped[key])
        self.assertEqual(zipped["checks"][0]["scope"]["references"], refs)
        dev = self.scan(environment="development", evaluated_at=BEFORE)
        self.assertEqual(dev["decision"], "REVIEW")
        self.assertEqual(dev["policy"]["outcomes"][0]["waivers"], [])
        policy = json.loads((FIX / "policy.json").read_text())
        policy["version"] = "release-2"
        policy["environments"]["production"]["rules"]["missing-action"]["effect"] = "REVIEW"
        changed = self.scan(policy=policy, baseline_run_id=base["run_id"])
        self.assertEqual(changed["decision"], "REVIEW")
        self.assertEqual(changed["comparison"]["summary"]["persistent"], 1)
        self.assertEqual(changed["comparison"]["policy_decisions"]["current"]["version"], "release-2")
        flow = self.repo / FILE
        flow.write_text(flow.read_text().replace("id: local", "id: other"))
        self.assertEqual(self.scan(evaluated_at=BEFORE)["decision"], "BLOCK")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.scan(snapshot=base["project"]["revision"]["snapshot"])

    def test_verified_correction_and_uncertainty(self):
        base = self.scan()
        action = self.repo / "actions/build/action.yml"
        action.parent.mkdir(parents=True)
        action.write_text("name: fixture\n")
        (self.repo / "tools/check.sh").unlink()
        fixed = self.scan(baseline_run_id=base["run_id"])
        self.assertEqual(fixed["comparison"]["summary"]["resolved"], 1)
        self.assertEqual((fixed["decision"], fixed["findings"][0]["line"]), ("BLOCK", 12))
        flow = self.repo / FILE
        flow.write_text(flow.read_text().replace("bash check.sh", 'bash "${{ inputs.script }}"'))
        dynamic = self.scan(baseline_run_id=fixed["run_id"])
        self.assertEqual(dynamic["comparison"]["summary"]["unverified"], 1)
        self.assertEqual(dynamic["decision"], "INCOMPLETE")
        copy = shutil.copytree(self.repo, self.tmp / "other")
        different = self.scan(copy, baseline_run_id=base["run_id"])
        self.assertFalse(different["comparison"]["comparable"])
        action.unlink()
        shutil.copyfile(flow, flow.with_name("other.yml"))
        flow.chmod(0)
        self.addCleanup(flow.chmod, 0o600)
        partial = self.scan(baseline_run_id=base["run_id"])
        self.assertEqual(partial["decision"], "BLOCK")
        self.assertEqual(partial["coverage"]["state"], "partial")
        self.assertEqual(partial["comparison"]["summary"]["unverified"], 1)

    def test_target_link_is_uncertain(self):
        (self.repo / "actions").symlink_to(self.tmp, target_is_directory=True)
        report = self.scan()
        self.assertEqual(report["decision"], "INCOMPLETE")
        self.assertFalse(report["findings"])

    def test_native_permissions_policy_and_saved_ui(self):
        flow = self.repo / FILE
        flow.write_text(flow.read_text().replace("read-all", "write-all"))
        first = self.scan(checks=["gha.permissions"])
        finding = next(f for f in first["findings"] if f["check"] == "gha.permissions")
        doc = json.loads((FIX / "policy.json").read_text())
        selector = f"gha.permissions:{finding['rule']}"
        doc["environments"]["production"]["rules"][selector] = dict(version="2", effect="REVIEW")
        report = self.scan(policy=doc, evaluated_at=BEFORE)
        self.assertEqual(report["decision"], "REVIEW")
        app = AppTest.from_file(str(Path(prism.ui.__file__).with_name("app.py")), default_timeout=30)
        app.query_params["run"] = report["run_id"]
        app.run()
        self.assertFalse(app.exception)
        rendered = " ".join(t.value for t in app.text)
        for value in [self.commit, report["run_id"], "release-1", FILE + ":9", selector + "@2"]:
            self.assertIn(value, rendered)

    def test_corrected_reference_and_linked_archive_target(self):
        import stat
        import zipfile
        baseline = self.scan()
        flow = self.repo / FILE
        flow.write_text(flow.read_text().replace("./actions/build", "./actions/package"))
        action = self.repo / "actions/package/action.yaml"
        action.parent.mkdir(parents=True)
        action.write_text("name: package\n")
        report = self.scan(baseline_run_id=baseline["run_id"])
        self.assertEqual(report["decision"], "PASS")
        entry, = report["comparison"]["findings"]
        self.assertEqual(entry["status"], "resolved")
        self.assertIn("actions/package/action.yaml", entry["reason"])
        archive = shutil.make_archive(str(self.tmp / "links"), "zip", FIX / "tree")
        with zipfile.ZipFile(archive, "a") as out:
            link = zipfile.ZipInfo("actions")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            out.writestr(link, "tools")
        report = self.scan(archive)
        self.assertEqual(report["decision"], "INCOMPLETE")
        self.assertFalse(report["findings"])

    def test_scan_from_ui_with_selected_baseline_and_policy(self):
        baseline = self.scan(environment="development")
        app = AppTest.from_file(str(Path(prism.ui.__file__).with_name("app.py")), default_timeout=30).run()
        for label, value in (("Local policy JSON path", str(FIX / "policy.json")), ("Target environment", "production"),
                             ("Local repository folder or ZIP file", str(self.repo))):
            next(t for t in app.text_input if t.label == label).input(value)
        next(m for m in app.multiselect if m.label == "Checks").set_value(["gha.references"])
        next(s for s in app.selectbox if s.label == "Scan baseline").select(baseline["run_id"])
        app.run()
        next(b for b in app.button if b.label == "Run checks").click().run()
        self.assertFalse(app.exception)
        saved = service.read(app.session_state["run_id"])
        self.assertEqual(saved["baseline_run_id"], baseline["run_id"])
        self.assertEqual(saved["policy"]["environment"], "production")
        self.assertEqual(saved["comparison"]["summary"]["persistent"], 1)
