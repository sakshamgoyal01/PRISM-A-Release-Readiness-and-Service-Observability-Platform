"""Installed-wheel regressions for intermediate Gitleaks output and default Deno coverage.

Run outside the checkout with PRISM_TOOLS_PATH pointing to the real scanners.
"""
import json
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from prism import service
from prism.scan import tools

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def main():
    canary = json.loads((FIXTURES / "reports/paired-expected.json").read_text())["synthetic_secret"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "project"
        root.mkdir()
        env = {"PRISM_HOME": str(Path(tmp) / "home"), "PRISM_CHECKS": ""}
        with patch.dict(os.environ, env):
            (root / "token.txt").write_text(canary)
            (root / "control.txt").write_text("ordinary documentation placeholder")
            start = subprocess.Popen
            observed = []

            def audit(command, *args, **kwargs):
                if "--report-path" in command:
                    assert command[command.index("--report-path") + 1] == "-"
                    assert kwargs["stdout"] == subprocess.PIPE and kwargs["stderr"] == subprocess.DEVNULL
                    observed.append(kwargs["cwd"])
                return start(command, *args, **kwargs)

            with patch.object(subprocess, "Popen", audit):
                report = service.scan(root, checks=["code.secrets"])
            assert len(observed) == 1 and not observed[0].exists()
            assert [(f["file"], f["rule"]) for f in report["findings"]] == [("token.txt", "github-pat")]
            assert canary not in json.dumps(service.read(report["run_id"]))
            print("PASS real Gitleaks report destination was stdout, stdout was a pipe, stderr was discarded")

            (root / "deno.json").write_text('{"imports":{"lodash":"npm:lodash@4.17.20"}}')
            (root / "deno.lock").write_text('{"version":"4","npm":{}}')
            for keep_secret in (True, False):
                if not keep_secret:
                    (root / "token.txt").unlink()
                report = service.scan(root)
                checks = {c["id"]: c for c in report["checks"]}
                assert len(checks) == 8
                assert checks["code.secrets"]["outcome"] == ("findings" if keep_secret else "clean")
                assert report["decision"] == ("BLOCK" if keep_secret else "INCOMPLETE")
                assert report["coverage"]["state"] == "partial"
                assert {t["id"] for t in checks["code.dependencies"]["targets"] if t["state"] == "skipped"} == {
                    "deno.json", "deno.lock"}
                print(f"PASS default scan returned {report['decision']} with both Deno gaps")


if __name__ == "__main__":
    main()
