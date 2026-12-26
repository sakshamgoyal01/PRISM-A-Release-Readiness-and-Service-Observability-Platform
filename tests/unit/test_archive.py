import contextlib
import os
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from prism.scan import archive


def make_zip(path, members, links=(), specials=()):
    """members: {name: bytes or None (folder)}; links: {name: target}; specials: names written as FIFOs."""
    with zipfile.ZipFile(path, "w") as out:
        for name, data in members.items():
            if data is None:
                out.writestr(zipfile.ZipInfo(name.rstrip("/") + "/"), b"")
            else:
                out.writestr(name, data)
        for name, target in dict(links).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            out.writestr(info, target)
        for name in specials:
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFIFO | 0o644) << 16
            out.writestr(info, b"")
    return path


@contextlib.contextmanager
def private_tmp():
    """A private temporary root, so residual prism-zip-* directories can be counted."""
    with tempfile.TemporaryDirectory() as tmp, mock.patch.object(tempfile, "tempdir", tmp):
        yield Path(tmp)


def residue(root):
    return [p.name for p in Path(root).iterdir() if p.name.startswith(archive.PREFIX)]


class Extraction(unittest.TestCase):
    def test_root_level_and_enclosing_folder_yield_the_same_tree(self):
        files = {"app.py": b"print(1)\n", "docs/readme.md": b"hi\n"}
        with private_tmp() as tmp:
            flat = make_zip(tmp / "flat.zip", files)
            nested = make_zip(tmp / "nested.zip", {f"project/{k}": v for k, v in files.items()} |
                              {"__MACOSX/project/._app.py": b"x"})
            trees = {}
            for label, path in (("root-level", flat), ("enclosing-folder", nested)):
                with archive.extract(path) as snapshot:
                    self.assertEqual(snapshot.input["layout"], label)
                    trees[label] = sorted(p.relative_to(snapshot.root).as_posix() for p in snapshot.root.rglob("*")
                                          if p.is_file())
                    workspace = snapshot.root
                    self.assertEqual(oct(os.stat(next(snapshot.root.rglob("app.py"))).st_mode & 0o777), "0o600")
                self.assertFalse(workspace.exists())
            self.assertEqual(trees["root-level"], trees["enclosing-folder"])
            with archive.extract(nested) as snapshot:
                self.assertEqual(snapshot.input["skipped"][0]["path"], "__MACOSX/project/._app.py")
            self.assertEqual(residue(tmp), [])

    def test_link_inside_is_listed_not_extracted(self):
        with private_tmp() as tmp:
            path = make_zip(tmp / "a.zip", {"src/app.py": b"x\n"}, links={"docs/link": "../src/app.py"})
            with archive.extract(path) as snapshot:
                self.assertFalse(os.path.lexists(snapshot.root / "docs" / "link"))
                self.assertIn("links are not extracted", snapshot.input["skipped"][0]["reason"])

    def test_rejections_leave_nothing_behind(self):
        cases = {
            "traversal": (dict(members={"../outside.txt": b"x"}), "outside"),
            "absolute": (dict(members={"/tmp/absolute.txt": b"x"}), "absolute"),
            "backslash": (dict(members={"a\\b.txt": b"x"}), "backslash"),
            "link-outside": (dict(members={"a.txt": b"x"}, links={"escape": "../../outside"}), "link"),
            "link-absolute": (dict(members={"a.txt": b"x"}, links={"escape": "/etc/passwd"}), "link"),
            "case-conflict": (dict(members={"A.txt": b"x", "a.txt": b"y"}), "conflict"),
            "file-and-folder": (dict(members={"x": b"x", "x/y.txt": b"y"}), "conflict"),
            "special": (dict(members={"a.txt": b"x"}, specials=["pipe"]), "pipe"),
            "empty": (dict(members={"only/": None}), "no files"),
        }
        with private_tmp() as tmp:
            for name, (spec, fragment) in cases.items():
                with self.subTest(case=name):
                    path = make_zip(tmp / f"{name}.zip", **spec)
                    with self.assertRaises(archive.ArchiveError) as caught:
                        with archive.extract(path):
                            self.fail("extraction should have been rejected")
                    self.assertIn(fragment, str(caught.exception))
                    self.assertEqual(residue(tmp), [])

    def test_duplicate_member_is_rejected(self):
        with private_tmp() as tmp:
            path = tmp / "dup.zip"
            with zipfile.ZipFile(path, "w") as out, self.assertWarns(UserWarning):
                out.writestr("a.txt", b"1")
                out.writestr("a.txt", b"2")
            with self.assertRaisesRegex(archive.ArchiveError, "more than once"):
                with archive.extract(path):
                    pass
            self.assertEqual(residue(tmp), [])

    def test_limits_are_enforced(self):
        files = {f"f{i}.txt": b"x" * 600 for i in range(4)}
        cases = {archive.MAX_ENTRIES_ENV: ("3", "entries"), archive.MAX_FILE_BYTES_ENV: ("500", "larger than"),
                 archive.MAX_TOTAL_BYTES_ENV: ("2000", "expand")}
        with private_tmp() as tmp:
            path = make_zip(tmp / "limits.zip", files)
            for variable, (value, fragment) in cases.items():
                with self.subTest(limit=variable), mock.patch.dict(os.environ, {variable: value}):
                    with self.assertRaisesRegex(archive.ArchiveError, fragment):
                        with archive.extract(path):
                            pass
                    self.assertEqual(residue(tmp), [])
            with mock.patch.dict(os.environ, {archive.MAX_ENTRIES_ENV: "zero"}):
                with self.assertRaisesRegex(archive.ArchiveError, "positive whole number"):
                    with archive.extract(path):
                        pass

    def test_streamed_bytes_are_limited_even_when_the_header_understates_them(self):
        with private_tmp() as tmp:
            path = make_zip(tmp / "big.zip", {"big.txt": b"x" * 5000})
            real_plan = archive._plan

            def understated(zip_file, limit):
                files, dirs, skipped = real_plan(zip_file, dict(limit, max_file_bytes=10 ** 9, max_total_bytes=10 ** 9))
                return files, dirs, skipped

            with mock.patch.object(archive, "_plan", understated), \
                    mock.patch.dict(os.environ, {archive.MAX_FILE_BYTES_ENV: "1000"}):
                with self.assertRaisesRegex(archive.ArchiveError, "expanded beyond"):
                    with archive.extract(path):
                        pass
            self.assertEqual(residue(tmp), [])

    def test_interrupted_extraction_and_interrupted_scan_clean_up(self):
        with private_tmp() as tmp:
            path = make_zip(tmp / "a.zip", {"a.txt": b"1", "b.txt": b"2"})
            calls = []
            real_write = archive._write

            def interrupt(*args):
                calls.append(1)
                if len(calls) == 2:
                    raise KeyboardInterrupt
                return real_write(*args)

            with mock.patch.object(archive, "_write", interrupt), self.assertRaises(KeyboardInterrupt):
                with archive.extract(path):
                    pass
            self.assertEqual(residue(tmp), [])
            with self.assertRaises(KeyboardInterrupt):
                with archive.extract(path):
                    raise KeyboardInterrupt
            self.assertEqual(residue(tmp), [])

    def test_corrupt_and_non_zip_input(self):
        with private_tmp() as tmp:
            bad = tmp / "bad.zip"
            bad.write_bytes(b"PK\x03\x04 not really a zip")
            with self.assertRaisesRegex(archive.ArchiveError, "not a readable ZIP"):
                with archive.extract(bad):
                    pass
            good = make_zip(tmp / "crc.zip", {"a.txt": b"hello world" * 100})
            data = bytearray(good.read_bytes())
            offset = data.find(b"a.txt") + len(b"a.txt")
            data[offset + 5] ^= 0xFF
            good.write_bytes(bytes(data))
            with self.assertRaises(archive.ArchiveError):
                with archive.extract(good):
                    pass
            self.assertEqual(residue(tmp), [])


if __name__ == "__main__":
    unittest.main()
