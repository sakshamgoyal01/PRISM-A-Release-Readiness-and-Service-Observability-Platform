"""Materialize the two-workspace acceptance inputs before starting the team service."""
import json
import subprocess
from pathlib import Path

from prism import service, findings
from prism.storage import triage

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
SPEC = json.loads((FIXTURES / "phase4/actors.json").read_text())


def local_report(work):
    repo = work / SPEC["private"]
    subprocess.run(["sh", FIXTURES / "phase3/make-repo.sh", repo], check=True)
    report = service.scan(repo, policy=FIXTURES / "phase3/policy.json", environment="production",
                          evaluated_at="2027-01-01T00:00:00Z", checks=["gha.references"])
    assert report["decision"] == "BLOCK" and report["project"]["revision"]["git"] == SPEC["baseline"]
    project = report["project"]["id"]
    entry = findings.items(report)[0]
    triage.update(project, [entry["key"]], "open", SPEC["private"])
    assert SPEC["private"] in json.dumps(findings.export_rows([(1,entry)], triage.load(project)))
    return repo, report
