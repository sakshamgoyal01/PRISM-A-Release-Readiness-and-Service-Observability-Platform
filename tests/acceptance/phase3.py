"""Run outside the checkout with the installed wheel's Python. Use an empty work directory."""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
EXPIRY = "2027-01-01T00:00:00Z"


def main(work, tools):
    work.mkdir()
    repo = work / "repo"
    env = dict(os.environ, PRISM_HOME=str(work / "home"), PRISM_TOOLS_PATH=str(tools),
               OPENAI_API_KEY="", ANTHROPIC_API_KEY="")
    cli = Path(sys.executable).with_name("prism")
    subprocess.run(["sh", FIXTURES / "phase3/make-repo.sh", repo], check=True)
    policy = FIXTURES / "phase3/policy.json"
    args = ["--checks", "gha.references", "--environment", "production", "--policy", policy]

    def run(label, code, *command):
        result = subprocess.run([cli, *command, "--json"], env=env, cwd=work, capture_output=True, text=True)
        assert result.returncode == code, (label, result.returncode, result.stderr)
        report = json.loads(result.stdout)
        (work / f"{label}.json").write_text(result.stdout)
        print(label, report["run_id"], report["decision"], report["coverage"]["state"], code)
        return report

    pre = run("active", 0, "scan", repo, *args, "--evaluated-at", "2026-12-31T23:59:59Z")
    blocked = run("expired", 2, "rerun", pre["run_id"], "--evaluated-at", EXPIRY)
    assert blocked["comparison"]["summary"]["persistent"] == 1
    archive = shutil.make_archive(str(work / "project"), "zip", FIXTURES / "phase3/tree")
    zipped = run("archive", 2, "scan", archive, *args, "--evaluated-at", EXPIRY)
    for k in ("findings", "policy", "coverage", "decision"):
        assert zipped[k] == blocked[k], k
    assert zipped["checks"][0]["scope"] == blocked["checks"][0]["scope"]
    target = repo / "actions/build/action.yml"
    target.parent.mkdir(parents=True)
    target.write_text("name: fixture\n")
    git_env = dict(env, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="Fixture",
                   GIT_COMMITTER_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                   GIT_COMMITTER_EMAIL="fixture@example.invalid", GIT_AUTHOR_DATE="2026-12-02T00:00:00Z",
                   GIT_COMMITTER_DATE="2026-12-02T00:00:00Z")
    subprocess.run(["git", "add", "actions"], cwd=repo, env=git_env, check=True)
    subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-qm", "restore action"], cwd=repo,
                   env=git_env, check=True)
    fixed = run("corrected", 0, "rerun", blocked["run_id"], "--evaluated-at", EXPIRY)
    assert fixed["comparison"]["summary"]["resolved"] == 1
    print("verified commits", blocked["project"]["revision"]["git"], fixed["project"]["revision"]["git"])
    doc = json.loads(policy.read_text())
    doc["environments"]["production"]["rules"]["code.secrets:github-pat"] = dict(version="2", effect="REVIEW")
    external_policy = work / "external.json"
    external_policy.write_text(json.dumps(doc))
    shutil.copyfile(FIXTURES / "repositories/paired/services/api/settings.py", repo / "settings.py")
    external = run("external", 1, "scan", repo, "--policy", external_policy, "--environment", "production",
                   "--checks", "gha.references", "--evaluated-at", EXPIRY)
    outcome, = external["policy"]["outcomes"]
    assert outcome["selector"] == "code.secrets:github-pat" and outcome["rule_version"] == "2"
    secret = json.loads((FIXTURES / "reports/paired-expected.json").read_text())["synthetic_secret"]
    assert secret not in json.dumps(external)
    print("Gitleaks", external["scanner"]["tools"]["gitleaks"]["version"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--tools", type=Path, required=True)
    opts = parser.parse_args()
    main(opts.work.resolve(), opts.tools.resolve())
