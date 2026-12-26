"""Differential check against the pinned taudit implementation.

Runs only when PRISM_TAUDIT_ORACLE points to a binary built by
tools/taudit-oracle/build.sh. For every token identity the oracle reports, the
upstream finding categories and severities must equal what PRISM's resolution
predicts; each place they differ is an intentional difference numbered in
src/prism/blackbox/PROVENANCE.md.
"""
import json
import os
import subprocess
import unittest

from prism.blackbox import engine
from tests.helpers import FIXTURES

ORACLE = os.getenv("PRISM_TAUDIT_ORACLE")
OVER_HIGH = ("over_privileged_identity", "high")
OVER_MEDIUM = ("over_privileged_identity", "medium")
NO_BLOCK = ("no_workflow_level_permissions_block", "medium")


def oracle(path):
    return json.loads(subprocess.run([ORACLE, str(path)], check=True, capture_output=True, text=True).stdout)


def upstream_expectation(resolution, flagged):
    """Upstream (category, severity) list implied by one PRISM job resolution, or None when not comparable."""
    state, declaration = resolution["state"], resolution.get("declaration") or {}
    if state == "resolved":
        if declaration.get("text") == "{}":
            return [OVER_MEDIUM]                       # difference 1: upstream renders "{  }" as Unknown
        return [OVER_HIGH] if flagged else []          # difference 4: PRISM splits write-all/high and write/medium
    if state == "default-unknown":
        return sorted([OVER_MEDIUM, NO_BLOCK])
    reason = resolution["reason"]
    if "run-time expression" in reason:
        return [OVER_MEDIUM]                           # difference 5
    if "recognized GITHUB_TOKEN scope" in reason or "GitHub accepts" in reason:
        return []                                      # difference 8: upstream calls it Constrained
    return None


@unittest.skipUnless(ORACLE and os.access(ORACLE, os.X_OK), "PRISM_TAUDIT_ORACLE not set")
class ReferenceDifferential(unittest.TestCase):
    def test_fixtures(self):
        checked = compared = 0
        for repo in sorted(p for p in FIXTURES.iterdir() if p.is_dir()):
            report = engine.scan(repo)
            for entry in report["coverage"]["files"]:
                with self.subTest(file=f"{repo.name}/{entry['path']}"):
                    upstream = oracle(repo / entry["path"])
                    if "error" in upstream:
                        # taudit rejects the whole file; PRISM may keep jobs it understood but never calls it complete.
                        self.assertNotEqual(entry["state"], "complete")
                        continue
                    checked += 1
                    observed = {}
                    for finding in upstream["findings"]:
                        observed.setdefault(finding["identity"], []).append((finding["category"], finding["severity"]))
                    if entry["state"] == "failed":
                        # difference 7: upstream builds a job-less graph with no findings.
                        self.assertEqual(observed, {})
                        continue
                    tokens = {i["name"]: i for i in upstream["identities"]}
                    findings = [f for f in report["findings"] if f["file"] == entry["path"]]
                    expected = {}
                    for res in (r for r in report["resolutions"] if r["file"] == entry["path"]):
                        name = f"GITHUB_TOKEN ({res['job']})"
                        name = name if name in tokens else "GITHUB_TOKEN"
                        flagged = [f for f in findings if f["job"] == res["job"]]
                        if res["state"] == "resolved":
                            text = res["declaration"]["text"]
                            self.assertEqual("{  }" if text == "{}" else text, tokens[name]["permissions"])
                        elif res["state"] == "default-unknown":
                            self.assertEqual([f["rule"] for f in flagged], ["gha.permissions.undeclared"])
                        else:
                            self.assertEqual(flagged, [])
                        want = upstream_expectation(res, flagged)
                        if want is None:
                            continue
                        self.assertEqual(expected.setdefault(name, want), want, f"{name} has conflicting jobs")
                    for name, want in expected.items():
                        self.assertEqual(sorted(observed.get(name, [])), sorted(want), name)
                        compared += 1
                    self.assertEqual(upstream["partial"] == "Partial",
                                     any(r.get("calls") for r in report["resolutions"] if r["file"] == entry["path"]))
        self.assertGreaterEqual(checked, 10)
        self.assertGreaterEqual(compared, 13)


if __name__ == "__main__":
    unittest.main()
