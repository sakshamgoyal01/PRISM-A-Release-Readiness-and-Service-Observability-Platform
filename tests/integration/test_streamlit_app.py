"""Streamlit interface driven headlessly through streamlit.testing.AppTest."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from streamlit.testing.v1 import AppTest

import prism.ui
from prism import service
from prism.advice import providers
from prism.cli.main import main
from prism.storage import triage
from tests.helpers import copy_fixture, isolated_home

APP = str(Path(prism.ui.__file__).with_name("app.py"))


def texts(app):
    return " ".join(str(e.value) for kind in ("markdown", "text", "info", "warning", "error", "success", "caption", "code")
                    for e in getattr(app, kind))


class StreamlitApp(unittest.TestCase):
    def open(self, run_id=None):
        app = AppTest.from_file(APP, default_timeout=30)
        if run_id:
            app.query_params["run"] = run_id
        return app.run()

    def test_direct_script_uses_its_own_package(self):
        with isolated_home() as tmp:
            shadow = tmp / "prism"
            shadow.mkdir()
            (shadow / "__init__.py").write_text("raise ImportError('An unrelated PRISM took precedence')")
            probe = """
from pathlib import Path
import sys
from streamlit.testing.v1 import AppTest

app = AppTest.from_file(sys.argv[1], default_timeout=30).run()
assert not app.exception, [e.message for e in app.exception]
from prism import service
assert Path(service.__file__).resolve().parent == Path(sys.argv[1]).resolve().parents[1]
"""
            subprocess.run([sys.executable, "-c", probe, APP], cwd=tmp,
                           env=dict(os.environ, PYTHONPATH=str(tmp)), check=True, capture_output=True)

    def test_desktop_selection_scans_and_opens_each_input(self):
        with isolated_home() as tmp:
            repo = copy_fixture("broad-workflow", tmp)
            archive = shutil.make_archive(str(tmp / "project snapshot"), "zip", repo)
            app = self.open()
            app.multiselect[0].set_value(["gha.permissions"]).run()
            for index, (label, kind, path) in enumerate([
                ("Choose folder", "folder", str(repo)), ("Choose ZIP", "zip", archive)
            ], start=1):
                with mock.patch("prism.ui.picker.choose", return_value=path) as choose:
                    next(b for b in app.button if b.label == label).click().run()
                    choose.assert_called_once_with(kind)
                self.assertFalse(app.exception)
                runs = service.list_runs()
                self.assertEqual(len(runs), index)
                self.assertIn(f"Run {runs[0]['run_id']}", texts(app))
                self.assertIn(".github/workflows/deploy.yml:3", texts(app))
                self.assertEqual(runs[0]["decision"], "BLOCK")
            with mock.patch("prism.ui.picker.choose", return_value=None):
                next(b for b in app.button if b.label == "Choose ZIP").click().run()
            self.assertEqual(len(service.list_runs()), 2)
            self.assertIn(f"Run {runs[0]['run_id']}", texts(app))

    def test_terminal_run_opens_by_id(self):
        with isolated_home() as tmp:
            first = service.scan(copy_fixture("broad-workflow", tmp))
            service.scan(copy_fixture("clean", tmp))
            app = self.open(first["run_id"])
            self.assertFalse(app.exception)
            page = texts(app)
            self.assertIn(f"Run {first['run_id']}", page)
            self.assertIn("BLOCK", page)
            self.assertIn(".github/workflows/deploy.yml:3", page)
            self.assertIn("every scope that supports write", page)
            search = next(t for t in app.text_input if t.label.startswith("Search"))
            search.input("job 'deploy'").run()
            self.assertIn("Showing 1 of 2 review items", texts(app))
            self.assertIn("Job 'deploy' declares `permissions: write-all` at line 3", texts(app))

    def test_findings_filter_and_triage(self):
        with isolated_home() as tmp:
            report = service.scan(copy_fixture("broad-workflow", tmp))
            app = self.open(report["run_id"])
            table = app.dataframe[0].value
            self.assertEqual(len(table), 2)
            next(m for m in app.multiselect if m.label == "Hide folders").select(".github/").run()
            self.assertIn("No review items match these filters.", texts(app))
            next(m for m in app.multiselect if m.label == "Hide folders").unselect(".github/").run()

            focus = next(f for f in report["findings"] if f["key"] and "'build'" in f["evidence"])
            next(s for s in app.selectbox if s.label == "Set status").select("false positive").run()
            next(t for t in app.text_input if t.label.startswith("Note")).input("test job only").run()
            next(b for b in app.button if b.label == "Save").click().run()
            self.assertFalse(app.exception)
            saved = triage.load(report["project"]["id"])
            self.assertEqual(saved[focus["key"]]["status"], "false positive")
            self.assertEqual(saved[focus["key"]]["note"], "test job only")
            self.assertEqual(service.read(report["run_id"])["decision"], "BLOCK")

            next(m for m in app.multiselect if m.label == "Triage status").select("open").run()
            self.assertIn("Showing 1 of 2 review items", texts(app))
            self.assertIn("Job 'deploy'", texts(app))

    def test_launcher_run_id_wins_over_newer_runs(self):
        with isolated_home() as tmp:
            older = service.scan(copy_fixture("broad-workflow", tmp))
            newer = service.scan(copy_fixture("clean", tmp))
            self.assertEqual(service.list_runs()[0]["run_id"], newer["run_id"])
            with mock.patch("prism.ui.workspace.serve") as launch:
                main(["ui", "--run", older["run_id"], "--port", "18547", "--no-browser"])
            self.assertEqual(launch.call_args.args[:3], (18547, older["run_id"], True))
            with mock.patch.dict(os.environ, {"PRISM_UI_RUN": older["run_id"]}):
                app = self.open()
            self.assertFalse(app.exception)
            page = texts(app)
            self.assertIn(f"Run {older['run_id']}", page)
            self.assertNotIn(f"Run {newer['run_id']}", page)
            self.assertIn("BLOCK", page)

    def test_launcher_without_run_clears_inherited_selection(self):
        with isolated_home(), mock.patch.dict(os.environ, {"PRISM_UI_RUN": "f" * 32}), \
                mock.patch("prism.ui.workspace.serve") as launch:
            main(["ui", "--no-browser"])
        self.assertIsNone(launch.call_args.args[1])

    def test_rerun_button_compares_with_baseline(self):
        with isolated_home() as tmp:
            repo = copy_fixture("verify-fix", tmp)
            baseline = service.scan(repo)
            path = repo / ".github/workflows/deploy.yml"
            path.write_text(path.read_text().replace("write-all", "read-all"))
            app = self.open(baseline["run_id"])
            next(b for b in app.button if b.label.startswith("Rerun checks")).click().run()
            self.assertFalse(app.exception)
            latest = service.list_runs()[0]
            self.assertEqual(latest["baseline_run_id"], baseline["run_id"])
            self.assertIn(f"Run {latest['run_id']}", texts(app))
            table = app.dataframe[-1].value
            self.assertEqual(list(table["status"]), ["✅ resolved"])

    def test_repository_scan_from_the_ui_uses_the_shared_coordinator(self):
        from tests.helpers import fake_tools
        from tests.integration.test_repository_scan import SECRET, prepare
        with isolated_home(checks="") as tmp, fake_tools():
            repo = prepare(tmp)
            app = self.open()
            next(t for t in app.text_input if t.label == "Local repository folder or ZIP file").input(str(repo)).run()
            next(b for b in app.button if b.label == "Run checks").click().run()
            self.assertFalse(app.exception)
            latest = service.list_runs()[0]
            report = service.read(latest["run_id"])
            page = texts(app)
            self.assertIn(f"Run {latest['run_id']}", page)
            self.assertIn("BLOCK", page)
            self.assertEqual(len(report["checks"]), 8)
            self.assertIn("pipelines.taudit", json.dumps([d.value.to_dict() for d in app.dataframe], default=str))
            self.assertNotIn(SECRET, page)

    def test_missing_key_message_and_no_send(self):
        with isolated_home() as tmp, mock.patch("prism.advice.providers.build_opener") as opener:
            report = service.scan(copy_fixture("job-override", tmp))
            app = self.open(report["run_id"])
            for provider in ("OpenAI", "Anthropic"):
                box = next(s for s in app.selectbox if s.label == "AI provider")
                box.select(next(k for k, p in providers.PROVIDERS.items() if p.label == provider)).run()
                self.assertIn(providers.MISSING_KEY, [i.value for i in app.info])
                self.assertFalse([b for b in app.button if b.label.startswith("Send evidence")])
            opener.assert_not_called()

    def test_preview_requires_approval(self):
        with isolated_home() as tmp, mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}):
            report = service.scan(copy_fixture("job-override", tmp))
            app = self.open(report["run_id"])
            next(t for t in app.text_input if t.label == "Model ID").input("model-x").run()
            self.assertEqual(json.loads(app.json[0].value), providers.evidence(report))
            send = next(b for b in app.button if b.label.startswith("Send evidence"))
            self.assertTrue(send.disabled)
            with mock.patch("prism.advice.providers.recommend", return_value="Use packages: read.") as recommend:
                app.checkbox[0].check().run()
                next(b for b in app.button if b.label.startswith("Send evidence")).click().run()
            self.assertIn("Use packages: read.", texts(app))
            self.assertEqual(recommend.call_args.kwargs["approved_token"],
                             providers.approval_token(providers.request_body(report, "openai", "model-x")))

    def test_invalid_utf8_triage_shows_decision_and_preserves_file(self):
        with isolated_home() as tmp:
            report = service.scan(copy_fixture("job-override", tmp))
            path = Path(os.environ["PRISM_HOME"]) / "triage" / f"{report['project']['id']}.json"
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(b"\xff")
            app = self.open(report["run_id"])
            self.assertEqual(list(app.exception), [])
            self.assertIn(report["decision"], texts(app))
            errors = [e.value for e in app.error]
            self.assertTrue(any("damaged" in e and "UTF-8" in e for e in errors), errors)
            next(b for b in app.button if b.label == "Save").click().run()
            self.assertEqual(list(app.exception), [])
            self.assertEqual(path.read_bytes(), b"\xff")
            next(m for m in app.multiselect if m.label == "Triage status").select("accepted risk").run()
            self.assertIn("No review items match", texts(app))
            self.assertTrue(any("UTF-8" in e.value for e in app.error))


if __name__ == "__main__":
    unittest.main()
