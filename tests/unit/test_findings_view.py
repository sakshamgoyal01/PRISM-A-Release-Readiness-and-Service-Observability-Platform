import unittest

from prism import findings


def finding(priority, check, path=None, **extra):
    return dict(priority=priority, check=check, file=path, target=path, title=f"{check} issue", rule="r",
                evidence="e", key=f"{check}-{path}", **extra)


SAMPLE = [
    finding("low", "code.sast", "build/out/a.py", line=3),
    finding("high", "code.secrets", "src/app.py"),
    finding("high", "containers.images", image="alpine:3", layer="base"),
    finding("medium", "code.sast", "buildkit/b.py"),
    finding("high", "code.sast", "setup.py"),
]


class Select(unittest.TestCase):
    def numbers(self, **filters):
        return [n for n, _ in findings.select(SAMPLE, {}, **filters)]

    def test_priority_sort_is_stable_and_orders_checks(self):
        self.assertEqual(self.numbers(), [5, 2, 3, 4, 1])

    def test_hide_matches_whole_folders_and_pseudo_folders(self):
        self.assertEqual(self.numbers(hide=["build"]), [5, 2, 3, 4])
        self.assertEqual(self.numbers(hide=["./build/out/"]), [5, 2, 3, 4])
        self.assertEqual(self.numbers(hide=["(container images)", "(repository root)"]), [2, 4, 1])

    def test_folder_counts_and_location(self):
        self.assertEqual(findings.folder_counts(SAMPLE), {"(container images)": 1, "(repository root)": 1,
                                                          "build/": 1, "buildkit/": 1, "src/": 1})
        self.assertEqual(findings.location(SAMPLE[0]), "build/out/a.py:3")
        self.assertEqual(findings.location(SAMPLE[2]), "alpine:3 · base")

    def test_filters_combine_and_triage_status_applies(self):
        triaged = {SAMPLE[1]["key"]: {"status": "accepted risk"}}
        self.assertEqual([n for n, _ in findings.select(SAMPLE, triaged, statuses=["open"])], [5, 3, 4, 1])
        self.assertEqual(self.numbers(priorities=["high"], checks=["code.sast"]), [5])
        self.assertEqual(self.numbers(search="BUILDKIT"), [4])


if __name__ == "__main__":
    unittest.main()
