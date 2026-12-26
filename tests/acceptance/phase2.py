"""Run with the wheel's Python, outside the checkout. Supply real local tool and DB paths."""
import argparse
import csv
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

from streamlit.testing.v1 import AppTest

import prism.ui

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
EXPECTED = json.loads((FIXTURES / "reports/paired-expected.json").read_text())
APP = Path(prism.ui.__file__).with_name("app.py")


def verify_expected(report):
    assert report["decision"] == EXPECTED["decision"]
    assert report["coverage"]["state"] == EXPECTED["coverage"], report["coverage"]
    checks = {c["id"]: c for c in report["checks"]}
    assert {k: c["outcome"] for k, c in checks.items()} == EXPECTED["checks"]
    for tool, tool_info in report["scanner"]["tools"].items():
        assert tool_info["version"] == EXPECTED["pinned"][tool], tool_info
    advisory = checks["code.dependencies"]["scope"]["advisories"]
    assert advisory["updated_at"] == EXPECTED["pinned"]["advisory_snapshot"]["updated_at"]
    keys = {}
    for expected in EXPECTED["findings"]:
        matches = [f for f in report["findings"] if re.fullmatch(expected["rule"], f["rule"]) and
                   all(f.get(k) == v for k, v in expected.items() if k not in ("id", "rule"))]
        assert len(matches) == 1, expected["id"]
        keys[expected["id"]] = matches[0]["key"]
    items = {i["key"]: i for i in report["review_items"]}
    for label, group in EXPECTED["groups"].items():
        match, = [i for i in items.values() if set(i["members"]) == {keys[m] for m in group["members"]}]
        assert match["component"]["label"] == group["component"]
        assert all(match[k] == group[k] for k in ("priority", "equivalence", "confidence"))
        keys[label] = match["key"]
    for name, fields in EXPECTED["single_source"].items():
        item = items[keys[name]]
        assert len(item["sources"]) == 1 and item["confidence"] == fields["confidence"]
        if "missing_evidence_mentions" in fields:
            assert fields["missing_evidence_mentions"] in str(item["missing_evidence"])
    for first, second, _ in EXPECTED["must_precede"]:
        assert list(items).index(keys[first]) < list(items).index(keys[second])
    return keys


def main(work, tools, cache):
    work.mkdir(parents=True)
    os.chdir(work)
    home = work / "home"
    logs = work / "outputs"
    logs.mkdir()
    os.environ.update(PRISM_HOME=str(home), PRISM_CHECKS="", PRISM_TOOLS_PATH=str(tools),
                      PRISM_TRIVY_CACHE=str(cache), PATH="/usr/bin:/bin",
                      OPENAI_API_KEY="", ANTHROPIC_API_KEY="")
    exe = Path(sys.executable).with_name("prism")
    assert "site-packages" in str(APP), APP
    commands = []

    def run(*args, code, env=None):
        proc = subprocess.run([exe, *args], env=dict(os.environ) | (env or {}), capture_output=True, text=True)
        commands.append(dict(args=list(map(str, args)), expected=code, observed=proc.returncode))
        (logs / "commands.json").write_text(json.dumps(commands, indent=2))
        for suffix, value in (("out", proc.stdout), ("err", proc.stderr)):
            (logs / f"{len(commands):02d}.{suffix}").write_text(value)
        assert proc.returncode == code, (args, proc.returncode, proc.stderr[-500:])
        return proc.stdout

    def scan(*args, env=None):
        return json.loads(run(*args, "--json", code=2, env=env))

    repo = work / "paired"
    shutil.copytree(FIXTURES / "repositories/paired", repo)
    archive = work / "paired.zip"
    shutil.copyfile(FIXTURES / "paired.zip", archive)
    base = scan("scan", repo)
    keys = verify_expected(base)
    zipped = scan("scan", archive)
    nested = work / "enclosed.zip"
    with zipfile.ZipFile(nested, "w") as z:
        for f in sorted(repo.rglob("*")):
            if f.is_file():
                z.write(f, f.relative_to(work))
    for report, layout in ((zipped, "root-level"), (scan("scan", nested), "enclosing-folder")):
        assert report["project"]["input"]["layout"] == layout
        for field in ("findings", "review_items", "decision", "coverage", "inventory", "resolutions"):
            assert report[field] == base[field], field
        assert report["project"]["revision"]["snapshot"] == base["project"]["revision"]["snapshot"]
        assert verify_expected(report) == keys

    run_id = zipped["run_id"]
    run("triage", run_id, "1", "--set", "accepted-risk", code=0)
    again = scan("rerun", run_id)
    assert again["comparison"]["review_summary"]["persistent"] == len(base["review_items"])
    rows = json.loads(run("findings", run_id, "--format", "json", code=0))
    assert rows[0]["triage"] == "accepted risk"
    assert [r["key"] for r in rows] == [i["key"] for i in base["review_items"]]
    csv_rows = list(csv.DictReader(io.StringIO(run("findings", run_id, "--format", "csv", code=0))))
    assert [json.loads(r["observations"]) for r in csv_rows] == [r["observations"] for r in rows]
    assert scan("show", run_id)["decision"] == "BLOCK"
    app = AppTest.from_file(str(APP), default_timeout=90)
    app.query_params["run"] = run_id
    app.run()
    assert not app.exception
    table = app.dataframe[0].value
    assert table["rule"].tolist() == [r["rule"] for r in rows]
    assert table["location"].tolist() == [r["location"] for r in rows]
    assert table["sources"].tolist() == [r["sources"] for r in rows]
    assert any(rows[0]["rationale"] in m.value for m in app.markdown)
    assert rows[0]["rationale"] in run("findings", run_id, "--detail", code=0)
    next(t for t in app.text_input if t.label == "Local repository folder or ZIP file").input(str(nested)).run()
    next(b for b in app.button if b.label == "Run checks").click().run()
    assert not app.exception
    from prism import service
    ui_report = service.read(service.list_runs()[0]["run_id"])
    assert ui_report["project"]["input"]["path"] == str(nested)
    assert ui_report["review_items"] == base["review_items"]

    old = FIXTURES / "reports/paired-0.3.4.json"
    old_id = json.loads(old.read_text())["run_id"]
    saved = home / "runs" / old_id / "report.json"
    saved.parent.mkdir()
    shutil.copyfile(old, saved)
    assert scan("show", old_id)["review_items_derived"]
    app = AppTest.from_file(str(APP), default_timeout=90)
    app.query_params["run"] = old_id
    app.run()
    assert not app.exception and len(app.dataframe[0].value) == 3 and saved.read_bytes() == old.read_bytes()

    workflow = repo / ".github/workflows/deploy.yml"
    workflow.write_text("# line move\n" + workflow.read_text().replace(
        "  publish:\n    runs-on: ubuntu-latest\n    permissions: write-all",
        "  publish:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read"))
    fixed = scan("rerun", base["run_id"])
    def comparison(report):
        return {i["key"]: i for i in report["comparison"]["review_items"]}
    assert comparison(fixed)[keys["deploy-token"]]["status"] == "persistent"
    assert comparison(fixed)[keys["publish-token"]]["status"] == "resolved"
    move, = [f for f in fixed["comparison"]["findings"] if f["key"] == keys["native-deploy"]]
    assert (move["baseline_line"], move["current_line"]) == (8, 9)
    limited = work / "limited"
    limited.mkdir()
    for tool in ("trivy", "gitleaks"):
        (limited / tool).symlink_to(tools / tool)
    degraded = scan("rerun", base["run_id"], env={"PRISM_TOOLS_PATH": str(limited)})
    assert degraded["coverage"]["state"] == "partial"
    assert {"code.sast", "pipelines.taudit"} <= set(degraded["coverage"]["incomplete_checks"])
    assert comparison(degraded)[keys["publish-token"]]["status"] == "unverified"
    assert comparison(degraded)[keys["deploy-token"]]["missing_sources"] == ["pipelines.taudit"]
    partial = AppTest.from_file(str(APP), default_timeout=90)
    partial.query_params["run"] = degraded["run_id"]
    partial.run()
    assert not partial.exception
    assert any("BLOCK" in m.value for m in partial.error)
    assert any(m.label == "Coverage" and m.value == "partial" for m in partial.metric)
    assert any("pipelines.taudit" in m.value for m in partial.error)
    stale = scan("scan", repo, env={"PRISM_ADVISORY_MAX_AGE_DAYS": "0"})
    assert any("days old" in g for g in stale["coverage"]["gaps"])
    packages = [i for i in stale["review_items"] if i["check"] == "code.dependencies"]
    assert packages and all(i["confidence"] == "low" and "stale" in i["rationale"] for i in packages)
    with zipfile.ZipFile(archive, "a") as z:
        z.writestr("README", "changed")
    changed = scan("rerun", run_id)
    assert not changed["comparison"]["comparable"] and not changed["comparison"]["review_summary"]["resolved"]
    archive.unlink()
    run("rerun", run_id, code=4)
    assert scan("show", run_id)["findings"] == zipped["findings"]
    secret = EXPECTED["synthetic_secret"].encode()
    for root in (logs, home / "runs"):
        for path in root.rglob("*"):
            if path.is_file():
                assert secret not in path.read_bytes(), path
    print(f'PASS: {len(base["findings"])} observations, {len(rows)} review items, '
          f'{len(commands)} CLI invocations. Full, degraded, rerun, exports and AppTest assertions passed.')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("work", "tools", "cache"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    main(args.work.resolve(), args.tools.resolve(), args.cache.resolve())
