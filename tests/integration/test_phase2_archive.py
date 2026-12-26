import json
import os
import tempfile
import unittest
import zipfile
from unittest import mock

from prism import service
from prism.scan import archive
from tests.helpers import REPO, fake_tools, isolated_home
from tests.integration.test_history_and_rerun import cli
from tests.integration.test_repository_continuity import FIXED, ORIGINAL, git, make_repo, workflow
from tests.unit.test_archive import make_zip, residue


class ArchiveRuns(unittest.TestCase):
    def test_reject_and_cancel_do_not_publish_or_leave_files(self):
        with isolated_home() as tmp, mock.patch.object(tempfile, "tempdir", str(tmp)):
            path = tmp / "test.zip"
            for files, links, limits in [
                ({"../escape": b"x"}, {}, {}),
                ({"project/a": b"x"}, {"project/link": "../outside"}, {}),
                ({"Foo/a": b"x", "foo/b": b"x"}, {}, {}),
                ({"a": b"x", "b": b"y"}, {}, {archive.MAX_ENTRIES_ENV: "1"}),
                ({"a": b"xxxxx"}, {}, {archive.MAX_FILE_BYTES_ENV: "4"}),
                ({"a": b"xxx", "b": b"xxx"}, {}, {archive.MAX_TOTAL_BYTES_ENV: "5"}),
            ]:
                make_zip(path, files, links)
                with mock.patch.dict(os.environ, limits):
                    self.assertEqual(cli("scan", str(path))[0], 4)
                self.assertEqual((residue(tmp), service.list_runs()), ([], []))
            make_zip(path, {"one": b"x", "two": b"y"})
            original_write = archive._write
            def interrupt(handle, info, *args):
                if info.filename == "two":
                    raise KeyboardInterrupt
                return original_write(handle, info, *args)
            with mock.patch.object(archive, "_write", interrupt), self.assertRaises(KeyboardInterrupt):
                service.scan(path)
            self.assertEqual((residue(tmp), service.list_runs()), ([], []))

    def test_secret_in_archive_name_stays_private_across_reruns(self):
        token = json.loads((REPO / "fixtures/reports/paired-expected.json").read_text())["synthetic_secret"]
        with isolated_home(checks="code.secrets") as tmp, fake_tools():
            path = tmp / (token + ".zip")
            make_zip(path, {"settings.txt": token.encode()})
            base = service.scan(path)
            self.assertEqual(base["decision"], "BLOCK")
            same = service.rerun(base["run_id"])
            self.assertTrue(same["comparison"]["comparable"])
            make_zip(path, {"settings.txt": b"ordinary placeholder"})
            changed = service.rerun(base["run_id"])
            self.assertEqual(changed["decision"], "PASS")
            for report in (base, same, changed):
                self.assertNotIn(token, json.dumps(service.read(report["run_id"])))
                self.assertTrue(report["project"]["input"]["path_redacted"])
            path.unlink()
            with self.assertRaisesRegex(ValueError, "path.*redacted"):
                service.rerun(base["run_id"])

    def test_zip_with_git_history_verifies_fix_after_cleanup(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            make_repo(root, ORIGINAL, str(tmp / "origin"))
            path = tmp / "source.zip"
            def pack():
                with zipfile.ZipFile(path, "w") as z:
                    for f in sorted(root.rglob("*")):
                        if f.is_file():
                            z.write(f, f.relative_to(root))
            pack()
            base = service.scan(path)
            workflow(root, FIXED)
            git(root, "commit", "-qam", "reduce permissions")
            pack()
            rerun = service.rerun(base["run_id"])
            self.assertEqual(rerun["comparison"]["review_summary"]["resolved"], 1)
            self.assertEqual(service.compare_runs(base["run_id"], rerun["run_id"]), rerun["comparison"])
