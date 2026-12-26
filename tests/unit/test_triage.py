import hashlib
import threading
import unittest

from prism.storage import runs, triage
from tests.helpers import isolated_home


class Triage(unittest.TestCase):
    def test_update_round_trip_and_reopen_clears(self):
        with isolated_home():
            self.assertEqual(triage.load("abc123"), {})
            triage.update("abc123", ["k1", "k2"], "accepted risk", "vendored, upstream tracks it")
            saved = triage.load("abc123")
            self.assertEqual({k: v["status"] for k, v in saved.items()}, {"k1": "accepted risk", "k2": "accepted risk"})
            self.assertEqual(saved["k1"]["note"], "vendored, upstream tracks it")
            self.assertEqual(oct((runs.home() / "triage").stat().st_mode & 0o777), "0o700")
            triage.update("abc123", ["k1"], "open", "")
            self.assertEqual(set(triage.load("abc123")), {"k2"})

    def test_status_only_update_keeps_note(self):
        with isolated_home():
            triage.update("p", ["k"], "in progress", "owner: api team")
            triage.update("p", ["k"], "false positive")
            self.assertEqual(triage.load("p")["k"], {**triage.load("p")["k"], "status": "false positive",
                                                     "note": "owner: api team"})

    def test_rejects_unknown_status_and_path_like_project_ids(self):
        with isolated_home():
            with self.assertRaises(ValueError):
                triage.update("p", ["k"], "ignored")
            for bad in ("../x", "a/b", "", None):
                with self.assertRaises(ValueError):
                    triage.load(bad)

    def test_concurrent_updates_preserve_both_writes(self):
        with isolated_home():
            triage.update("proj", ["seed"], "accepted risk", "initial")
            errors = []

            def worker(key):
                try:
                    for _ in range(10):
                        triage.update("proj", [key], "in progress", f"note-{key}")
                except BaseException as error:
                    errors.append(error)

            threads = [threading.Thread(target=worker, args=(f"k{i}",)) for i in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(errors, [])
            saved = triage.load("proj")
            self.assertEqual(set(saved), {"seed", "k0", "k1", "k2", "k3"})
            for i in range(4):
                self.assertEqual(saved[f"k{i}"]["status"], "in progress")
                self.assertEqual(saved[f"k{i}"]["note"], f"note-k{i}")

    def test_damaged_triage_file_raises_and_is_not_overwritten(self):
        with isolated_home():
            triage.update("proj", ["k1"], "accepted risk", "keep me")
            path = runs.home() / "triage" / "proj.json"
            damaged = path.read_bytes()[:-1]
            path.write_bytes(damaged)
            digest = hashlib.sha256(damaged).hexdigest()
            with self.assertRaises(triage.TriageError):
                triage.load("proj")
            with self.assertRaises(triage.TriageError):
                triage.update("proj", ["k2"], "in progress")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)

            for content in ("[]", '{"k1": {"status": "unknown"}}', '{"k1": "bad"}',
                            '{"k1": {"status": "in progress", "note": {"nested": 1}}}',
                            '{"k1": {"status": "in progress", "updated": 123}}'):
                path.write_text(content, encoding="utf-8")
                with self.assertRaises(triage.TriageError):
                    triage.load("proj")

            path.write_bytes(b"\xff")
            with self.assertRaises(triage.TriageError):
                triage.load("proj")
            with self.assertRaises(triage.TriageError):
                triage.update("proj", ["k2"], "in progress")
            self.assertEqual(path.read_bytes(), b"\xff")


if __name__ == "__main__":
    unittest.main()
