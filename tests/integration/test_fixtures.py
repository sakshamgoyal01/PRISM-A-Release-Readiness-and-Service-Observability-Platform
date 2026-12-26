"""Every fixture repository against the hand-written expectations in fixtures/reports/expected.json."""
import json
import unittest

from prism.blackbox import engine
from prism.contracts.report import RUNTIME_NOTE, SCHEMA, finding_key
from tests.helpers import EXPECTED, FIXTURES


class FixtureExpectations(unittest.TestCase):
    def test_all_fixtures(self):
        expected = json.loads(EXPECTED.read_text())
        self.assertEqual(expected["contract"], SCHEMA)
        # monorepo and polyglot are covered by monorepo-expected.json, paired by paired-expected.json.
        self.assertEqual(sorted(expected["fixtures"]), sorted(p.name for p in FIXTURES.iterdir()
                                                              if p.is_dir() and p.name not in ("monorepo", "polyglot", "paired")))
        for name, want in expected["fixtures"].items():
            with self.subTest(fixture=name):
                got = engine.scan(FIXTURES / name)
                self.assertEqual(got["decision"], want["decision"])
                self.assertEqual(got["coverage"]["state"], want["coverage"])
                files = {f["path"]: dict(state=f["state"], jobs={j["job"]: j["state"] for j in f["jobs"]})
                         for f in got["coverage"]["files"]}
                self.assertEqual(files, want["files"])
                self.assertEqual(len(got["findings"]), len(want["findings"]))
                for actual, wanted in zip(got["findings"], want["findings"]):
                    for field in ("rule", "priority", "file", "line", "job", "scope", "source"):
                        self.assertEqual(actual[field], wanted[field], field)
                    self.assertEqual(actual["key"], finding_key(wanted["rule"], wanted["file"], wanted["anchor"]))
                    for fragment in wanted.get("unknowns_contain", []):
                        self.assertTrue(any(fragment in u for u in actual["unknowns"]), (fragment, actual["unknowns"]))
                native, = got["checks"]
                if native["outcome"] == "not-applicable":
                    self.assertNotIn(RUNTIME_NOTE, got["notes"])
                else:
                    self.assertIn(RUNTIME_NOTE, got["notes"])

    def test_scan_is_deterministic(self):
        first, second = engine.scan(FIXTURES / "mixed-jobs"), engine.scan(FIXTURES / "mixed-jobs")
        for report in (first, second):
            for check in report["checks"]:
                check.pop("duration_ms")
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
