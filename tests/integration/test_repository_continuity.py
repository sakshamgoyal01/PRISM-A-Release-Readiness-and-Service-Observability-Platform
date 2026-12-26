"""A rerun verifies a fix only for the same repository, and only when it examined the whole workflow file.

Real local Git repositories are created with the git executable (tests only);
PRISM itself reads them without running git.
"""
import os
import shutil
import subprocess
import unittest
from pathlib import Path

from prism import service
from prism.blackbox import repository
from tests.helpers import isolated_home, workflow

ORIGINAL = "on: push\npermissions: write-all\njobs:\n  release:\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n"
FIXED = ORIGINAL.replace("write-all", "read-all")
GIT = shutil.which("git")


def git(root, *args):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_AUTHOR_NAME="t",
               GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    return subprocess.run([GIT, "-C", str(root), "-c", "commit.gpgsign=false", *args], check=True,
                          capture_output=True, text=True, env=env).stdout.strip()


def make_repo(root, text, origin):
    workflow(root, text or "on: push\njobs:\n  noop:\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n")
    git(root, "init", "-q")
    git(root, "remote", "add", "origin", origin)
    git(root, "add", ".")
    git(root, "commit", "-qm", "initial")


def outcome(report):
    comparison = report["comparison"]
    entry, = [e for e in comparison["findings"] if e["status"] != "new"] or [None]
    return comparison["comparable"], entry and entry["status"], entry and entry["reason"]


class FolderContinuity(unittest.TestCase):
    def test_recreated_folder_at_same_path_is_not_comparable(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            workflow(root, ORIGINAL)
            base = service.scan(root)
            root.rename(tmp / "archived")
            workflow(root, FIXED)
            comparable, status, reason = outcome(service.rerun(base["run_id"]))
            self.assertEqual((comparable, status), (False, "unverified"))
            self.assertIn("different checkout", reason)

    def test_moved_folder_keeps_identity(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            workflow(root, ORIGINAL)
            base = service.scan(root)
            moved = tmp / "renamed"
            root.rename(moved)
            workflow(moved, FIXED)
            self.assertEqual(outcome(service.scan(moved, baseline_run_id=base["run_id"]))[:2], (True, "resolved"))

    def test_unexamined_document_cannot_resolve(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            path = workflow(root, ORIGINAL)
            base = service.scan(root)
            path.write_text(FIXED + "---\n" + ORIGINAL)
            report = service.rerun(base["run_id"])
            self.assertEqual(report["decision"], "INCOMPLETE")
            comparable, status, reason = outcome(report)
            self.assertEqual((comparable, status), (True, "unverified"))
            self.assertIn("did not examine all of", reason)

    def test_gap_confined_to_another_job_keeps_verification(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            path = workflow(root, ORIGINAL)
            base = service.scan(root)
            path.write_text(FIXED + "  shared:\n    uses: octo-org/shared/.github/workflows/build.yml@v1\n")
            report = service.rerun(base["run_id"])
            self.assertEqual(report["coverage"]["state"], "partial")
            self.assertEqual(outcome(report)[:2], (True, "resolved"))


@unittest.skipUnless(GIT, "git executable not available to create test repositories")
class GitContinuity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with isolated_home() as tmp:
            try:
                git(tmp, "init", "-q", "probe")
            except subprocess.CalledProcessError as error:
                raise unittest.SkipTest(f"this environment cannot create Git repositories: {error.stderr.strip()}")

    def test_unrelated_repository_at_same_path_is_not_comparable(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            make_repo(root, ORIGINAL, str(tmp / "origin-A"))
            base = service.scan(root)
            root.rename(tmp / "archived-A")
            make_repo(root, FIXED, str(tmp / "origin-B"))
            report = service.rerun(base["run_id"])
            self.assertEqual(report["decision"], "PASS")
            self.assertEqual(outcome(report)[:2], (False, "unverified"))

    def test_unrelated_history_in_same_folder_is_not_comparable(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            make_repo(root, ORIGINAL, str(tmp / "origin-A"))
            base = service.scan(root)
            git(root, "checkout", "-q", "--orphan", "other")
            workflow(root, FIXED)
            git(root, "add", ".")
            git(root, "commit", "-qm", "unrelated")
            comparable, status, reason = outcome(service.rerun(base["run_id"]))
            self.assertEqual((comparable, status), (False, "unverified"))
            self.assertIn("not in the history", reason)

    def test_fix_committed_on_top_resolves_with_loose_and_packed_objects(self):
        for pack in (None, ["gc", "-q"], ["repack", "-adfq", "--depth=50", "--window=250"]):
            with self.subTest(pack=pack), isolated_home() as tmp:
                root = tmp / "checkout"
                make_repo(root, ORIGINAL, str(tmp / "origin"))
                path = root / ".github/workflows/ci.yml"
                base = service.scan(root)
                for number in range(25):
                    path.write_text(ORIGINAL + f"# revision {number}\n")
                    git(root, "commit", "-qam", "Routine maintenance commit with a long shared message body. " * 8
                        + str(number))
                path.write_text(FIXED)
                git(root, "commit", "-qam", "Fix permissions")
                if pack:
                    git(root, *pack)
                    self.assertTrue(list((root / ".git/objects/pack").glob("pack-*.idx")))
                    self.assertFalse(list((root / ".git/objects").glob("[0-9a-f][0-9a-f]/*")))
                self.assertEqual(outcome(service.rerun(base["run_id"]))[:2], (True, "resolved"))

    def test_rewritten_history_is_not_comparable(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            make_repo(root, ORIGINAL, str(tmp / "origin"))
            base = service.scan(root)
            workflow(root, FIXED)
            git(root, "commit", "-q", "-a", "--amend", "-m", "rewritten")
            self.assertEqual(outcome(service.rerun(base["run_id"]))[:2], (False, "unverified"))

    def test_linked_worktree_switched_to_unrelated_history_is_not_comparable(self):
        with isolated_home() as tmp:
            main, linked = tmp / "main", tmp / "linked"
            make_repo(main, ORIGINAL, str(tmp / "origin"))
            git(main, "worktree", "add", "-qb", "review", str(linked))
            self.assertTrue((linked / ".git").is_file())
            base = service.scan(linked)
            self.assertEqual(base["project"]["revision"]["git_state"], "unreadable")
            git(linked, "checkout", "-q", "--orphan", "unrelated")
            workflow(linked, FIXED)
            git(linked, "add", ".")
            git(linked, "commit", "-qm", "new root")
            report = service.rerun(base["run_id"])
            self.assertEqual(report["decision"], "PASS")
            comparable, status, reason = outcome(report)
            self.assertEqual((comparable, status), (False, "unverified"))
            self.assertIn("Git metadata PRISM cannot read", reason)

    def test_folder_inside_a_repository_is_not_comparable(self):
        with isolated_home() as tmp:
            make_repo(tmp / "outer", "", str(tmp / "origin"))
            inner = tmp / "outer" / "services" / "api"
            workflow(inner, ORIGINAL)
            base = service.scan(inner)
            self.assertEqual(base["project"]["revision"]["git_state"], "unreadable")
            self.assertIn("inside the Git working tree", base["project"]["revision"]["git_reason"])
            workflow(inner, FIXED)
            self.assertEqual(outcome(service.rerun(base["run_id"]))[:2], (False, "unverified"))

    def test_symlinked_git_directory_is_unreadable(self):
        with isolated_home() as tmp:
            make_repo(tmp / "real", ORIGINAL, str(tmp / "origin"))
            linked = tmp / "linked"
            workflow(linked, ORIGINAL)
            (linked / ".git").symlink_to(tmp / "real" / ".git")
            self.assertEqual(repository.git_state(linked)[0], "unreadable")

    def test_symbolic_branch_ref_resolves_to_the_commit(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            make_repo(root, ORIGINAL, str(tmp / "origin"))
            branch = git(root, "symbolic-ref", "--short", "HEAD")
            git(root, "symbolic-ref", "refs/heads/review", f"refs/heads/{branch}")
            git(root, "symbolic-ref", "HEAD", "refs/heads/review")
            base = service.scan(root)
            self.assertEqual(base["project"]["revision"]["git"], git(root, "rev-parse", "HEAD"))
            workflow(root, FIXED)
            git(root, "commit", "-q", "--amend", "-am", "replaced root")
            report = service.rerun(base["run_id"])
            self.assertEqual(report["project"]["revision"]["git"], git(root, "rev-parse", "HEAD"))
            self.assertEqual(outcome(report)[:2], (False, "unverified"))

    def test_symbolic_ref_chain_with_fix_on_top_still_resolves(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            make_repo(root, ORIGINAL, str(tmp / "origin"))
            branch = git(root, "symbolic-ref", "--short", "HEAD")
            git(root, "symbolic-ref", "refs/heads/review", f"refs/heads/{branch}")
            git(root, "symbolic-ref", "HEAD", "refs/heads/review")
            base = service.scan(root)
            workflow(root, FIXED)
            git(root, "commit", "-qam", "fix")
            self.assertEqual(outcome(service.rerun(base["run_id"]))[:2], (True, "resolved"))

    def test_symbolic_ref_loop_and_malformed_refs_are_unreadable(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            make_repo(root, ORIGINAL, str(tmp / "origin"))
            refs = root / ".git" / "refs" / "heads"
            for text in ("ref: refs/heads/loop", "ref: refs/heads/../../config", "not-a-commit-id", "ref: "):
                with self.subTest(text=text):
                    (refs / "loop").write_text(text + "\n")
                    (root / ".git" / "HEAD").write_text("ref: refs/heads/loop\n")
                    self.assertEqual(repository.git_state(root)[0], "unreadable")

    def test_uncommitted_fix_on_same_commit_resolves(self):
        with isolated_home() as tmp:
            root = tmp / "checkout"
            make_repo(root, ORIGINAL, str(tmp / "origin"))
            base = service.scan(root)
            workflow(root, FIXED)
            self.assertEqual(outcome(service.rerun(base["run_id"]))[:2], (True, "resolved"))


class DeltaDecoding(unittest.TestCase):
    def test_copy_and_insert_instructions(self):
        base = b"parent abc\nauthor t\n\nmessage"
        # Copy 11 bytes from offset 0, insert "x\n", copy 6 bytes from offset 11.
        delta = bytes([len(base), 19, 0x90, 11, 2]) + b"x\n" + bytes([0x91, 11, 6])
        self.assertEqual(repository.apply_delta(base, delta), b"parent abc\nx\nauthor")

    def test_malformed_delta_is_rejected(self):
        with self.assertRaises(Exception):
            repository.apply_delta(b"abc", bytes([3, 5, 0x91, 2, 9]))


if __name__ == "__main__":
    unittest.main()
