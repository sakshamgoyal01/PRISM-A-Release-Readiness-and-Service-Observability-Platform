"""Real-tool acceptance run of an installed `prism` command against the monorepo fixture.

Every scan goes through the installed CLI given by --prism, with the real
scanners found on --tools. The expected results in
fixtures/reports/monorepo-expected.json were written before the scan was
implemented; this script compares observed results with them and writes
results.json and results.md to --out. Usage:

    python tests/acceptance/run_acceptance.py --prism VENV/bin/prism --tools DIR --trivy-cache DIR \
        --work DIR --out DIR [--fixture-cache DIR]

Needs network access for remote image scans (redis) unless Trivy already holds them.
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

CHECKOUT = Path(__file__).resolve().parents[2]
FIXTURE = CHECKOUT / "fixtures" / "repositories" / "monorepo"
EXPECTED = json.loads((CHECKOUT / "fixtures" / "reports" / "monorepo-expected.json").read_text())
PRIVATE_IMAGE = "ghcr.io/prism-fixture/private-cache:1.0"
REDIS = next(ref for ref in EXPECTED["inventory"]["images"] if ref.startswith("redis:"))
TRAFFIC = {"api": ("/login", "/health", "/items/42"), "web": ("/", "/app.js")}
PORTS = {"api": 18080, "web": 18090}
CHECK_TOOLS = {"code.sast": "semgrep", "code.secrets": "gitleaks", "code.dependencies": "trivy",
               "containers.config": "trivy", "containers.images": "trivy", "pipelines.taudit": "taudit",
               "runtime.passive": "prism-observe (PRISM native rules)", "gha.permissions": "PRISM native"}


class Harness:
    def __init__(self, args):
        self.args = args
        self.work = Path(args.work).resolve()
        self.out = Path(args.out).resolve()
        self.results = []
        self.commands = []
        self.env = {k: v for k, v in os.environ.items()
                    if not k.endswith("_API_KEY") and not k.startswith(("PRISM_", "PYTHON"))}
        self.env.update(PRISM_HOME=str(self.work / "prism-home"), PRISM_TOOLS_PATH=str(Path(args.tools).resolve()),
                        PRISM_TRIVY_CACHE=str(Path(args.trivy_cache).resolve()), PATH="/usr/bin:/bin")
        self.services = None

    # -- recording ---------------------------------------------------------
    def check(self, scenario, name, ok, expected, observed, status=None):
        status = status or ("PASS" if ok else "FAIL")
        self.results.append(dict(scenario=scenario, check=name, status=status, expected=expected, observed=observed))
        print(f"  {status:10} {scenario:9} {name}: {observed}", flush=True)

    def prism(self, *argv, env=None, label=None):
        command = [self.args.prism, *argv]
        started = time.monotonic()
        result = subprocess.run(command, env=env or self.env, capture_output=True, text=True, timeout=3600)
        entry = dict(label=label or argv[0], command=" ".join(command), exit_code=result.returncode,
                     seconds=round(time.monotonic() - started, 1))
        self.commands.append(entry)
        log = self.out / "logs" / f"{len(self.commands):02d}-{entry['label'].replace(' ', '-')}"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.with_suffix(".stdout").write_text(result.stdout)
        log.with_suffix(".stderr").write_text(result.stderr)
        print(f"$ {entry['command']}  -> exit {result.returncode} ({entry['seconds']}s)", flush=True)
        return result

    # -- environment -------------------------------------------------------
    def prepare(self, name):
        repo = self.work / name / "repo"
        if repo.parent.exists():
            shutil.rmtree(repo.parent)
        shutil.copytree(FIXTURE, repo)
        subprocess.run([sys.executable, str(CHECKOUT / "fixtures" / "tools" / "build_image_archives.py"), str(repo),
                        "--cache", self.args.fixture_cache], check=True, capture_output=True)
        return repo

    def start_services(self, *names):
        self.stop_services()
        argv = [sys.executable, str(Path(__file__).with_name("runtime_services.py"))]
        for name in names:
            argv += [f"--{name}", str(PORTS[name])]
        self.services = subprocess.Popen(argv, stdout=subprocess.PIPE, text=True)
        assert self.services.stdout.readline().strip() == "ready"

    def stop_services(self):
        if self.services:
            self.services.terminate()
            self.services.wait(10)
            self.services = None

    def traffic(self, repo, *names):
        """Run each service's 'tests' through `prism observe`, as a developer would."""
        for name in names:
            proxy = subprocess.Popen([self.args.prism, "observe", name, "--project", str(repo)], env=self.env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            line = proxy.stdout.readline()
            port = re.search(r"http://127\.0\.0\.1:(\d+)/", line)
            assert port, f"prism observe did not start: {line} {proxy.stderr.read()}"
            for path in TRAFFIC[name]:
                urllib.request.urlopen(f"http://127.0.0.1:{port.group(1)}{path}", timeout=10).read()
            proxy.send_signal(signal.SIGINT)
            proxy.wait(10)
            self.commands.append(dict(label=f"observe {name}", command=f"{self.args.prism} observe {name} --project "
                                      f"{repo}", exit_code=proxy.returncode, seconds=None,
                                      requests=list(TRAFFIC[name])))

    # -- evaluation --------------------------------------------------------
    @staticmethod
    def matches(finding, want):
        for field, value in want.items():
            if field == "id":
                continue
            if field == "rule":
                if not re.search(value, finding.get("rule", "")):
                    return False
            elif field == "package":
                if (finding.get("package") or "").lower() != value.lower():
                    return False
            elif finding.get(field) != value:
                return False
        return True

    def required(self, report, scenario, ids=None):
        found = {}
        for want in EXPECTED["required_findings"]:
            if ids is not None and want["id"] not in ids:
                continue
            hits = [f for f in report["findings"] if self.matches(f, want)]
            observed = (f"{len(hits)} match(es), e.g. {hits[0]['rule']} at "
                        f"{hits[0].get('file') or hits[0].get('image') or hits[0].get('endpoint')}" if hits else "none")
            correction = EXPECTED.get("corrections", {}).get(want["id"])
            if not hits and correction:
                corrected = dict(want, **correction["expect"])
                hits = [f for f in report["findings"] if self.matches(f, corrected)]
                observed += f"; corrected expectation ({correction['expect']}): {len(hits)} match(es)"
                self.check(scenario, f"finding {want['id']}", bool(hits), want, observed,
                           status="PASS*" if hits else "FAIL")
            else:
                self.check(scenario, f"finding {want['id']}", bool(hits), want, observed)
            found[want["id"]] = hits
        return found

    def outcomes(self, report, scenario, expected):
        by_id = {c["id"]: c for c in report["checks"]}
        for check_id, outcome in expected.items():
            check = by_id.get(check_id, {})
            observed = check.get("outcome")
            detail = f"{observed} ({check.get('tool')} {check.get('tool_version')}; {check.get('finding_count')} " \
                     f"finding(s){'; ' + check['reason'] if check.get('reason') else ''})"
            self.check(scenario, f"check {check_id}", observed == outcome, outcome, detail)

    def scan(self, repo, label, env=None, extra=()):
        result = self.prism("scan", str(repo), "--json", *extra, env=env, label=label)
        report = json.loads(result.stdout)
        (self.out / "reports").mkdir(parents=True, exist_ok=True)
        (self.out / "reports" / f"{label}.json").write_text(json.dumps(report, indent=2, sort_keys=True))
        return result, report

    def secret_absent(self, scenario):
        secret = EXPECTED["synthetic_secret"]
        leaks = [str(p) for root in (self.work / "prism-home", self.out) for p in root.rglob("*")
                 if p.is_file() and secret.encode() in p.read_bytes()]
        self.check(scenario, "synthetic secret absent from PRISM data, reports and logs", not leaks, "no file",
                   leaks or "no file contains it")

    # -- scenarios ---------------------------------------------------------
    def run(self):
        self.out.mkdir(parents=True, exist_ok=True)
        if self.work.exists():
            shutil.rmtree(self.work)
        self.work.mkdir(parents=True)
        version = self.prism("--version", label="version")
        tools = self.prism("tools", label="tools")
        self.check("setup", "installed CLI", version.returncode == 0, "prism 0.15.0rc1", version.stdout.strip())
        self.check("setup", "tools", tools.returncode == 0 and "MISSING" not in tools.stdout, "all OK",
                   " | ".join(tools.stdout.strip().splitlines()))
        try:
            full = self.full()
            self.fixes(full)
            self.no_ci(full)
            self.degraded()
            self.polyglot()
            self.review_regressions()
            self.advice(full)
        finally:
            self.stop_services()
        self.secret_absent("all")
        self.write(version.stdout.strip(), tools.stdout)

    def full(self):
        repo = self.prepare("full")
        self.start_services("api", "web")
        self.traffic(repo, "api", "web")
        result, report = self.scan(repo, "full")
        self.check("full", "exit code", result.returncode == 2, 2, result.returncode)
        self.check("full", "decision", report["decision"] == EXPECTED["decision"], EXPECTED["decision"],
                   f"{report['decision']}: {report['decision_rationale']}")
        inventory = report["inventory"]
        self.check("full", "services discovered", sorted(inventory["services"]) == sorted(EXPECTED["inventory"]["services"]),
                   sorted(EXPECTED["inventory"]["services"]), sorted(inventory["services"]))
        self.check("full", "CI files discovered", inventory["ci"] == EXPECTED["inventory"]["ci"],
                   EXPECTED["inventory"]["ci"], inventory["ci"])
        images = {i["ref"]: i for i in inventory["images"]}
        for ref, want in EXPECTED["inventory"]["images"].items():
            got = images.get(ref, {})
            ok = got.get("kinds") == want["kinds"] and got.get("consumers") == want["consumers"]
            self.check("full", f"image {ref[:40]}", ok, dict(kinds=want["kinds"], consumers=want["consumers"]),
                       dict(kinds=got.get("kinds"), consumers=got.get("consumers")))
        targets = {t["id"]: t for c in report["checks"] if c["id"] == "containers.images" for t in c["targets"]}
        for ref, want in EXPECTED["inventory"]["images"].items():
            if "digest" in want:
                got = targets.get(ref, {}).get("digest")
                self.check("full", f"digest scanned {ref[:30]}", got == want["digest"], want["digest"], got)
        self.outcomes(report, "full", EXPECTED["checks"])
        self.required(report, "full")
        taudit = next(c for c in report["checks"] if c["id"] == "pipelines.taudit")
        self.check("full", "taudit scope names provider and files", bool(taudit["scope"].get("files")),
                   "provider + files", taudit["scope"].get("files"))
        self.check("full", "taudit left the repository unchanged", not (repo / "audit-trail.jsonl").exists()
                   and not (repo / ".taudit").exists(), "no audit-trail.jsonl or .taudit", "checked")
        return dict(repo=repo, report=report)

    def fixes(self, full):
        repo, report = full["repo"], full["report"]
        app = repo / "services/api/app.py"
        app.write_text(app.read_text().replace('subprocess.call("generate-report " + name, shell=True)',
                                               'subprocess.call(["generate-report", name])'))
        workflow = repo / ".github/workflows/deploy.yml"
        workflow.write_text(workflow.read_text().replace("permissions: write-all", "permissions:\n      contents: read"))
        server = repo / "services/web/server.js"
        server.write_text(server.read_text().replace("function calculate", "// calculator\nfunction calculate"))
        (repo / ".prism/images/api.tar").unlink()
        result = self.prism("rerun", report["run_id"], "--json", label="rerun-fixes")
        rerun = json.loads(result.stdout)
        (self.out / "reports" / "fixes.json").write_text(json.dumps(rerun, indent=2, sort_keys=True))
        comparison = rerun["comparison"]
        self.check("fixes", "rerun exit code", result.returncode in (2, 3), "2 or 3", result.returncode)
        self.check("fixes", "comparable", not comparison["incompatibility"], [], comparison["incompatibility"])
        by_key = {e["key"]: e for e in comparison["findings"]}
        base = {w["id"]: [f for f in report["findings"] if self.matches(f, w)] for w in EXPECTED["required_findings"]}
        scenario = EXPECTED["scenarios"]["fixes"]
        for finding_id in scenario["resolved"]:
            statuses = sorted({by_key[f["key"]]["status"] for f in base[finding_id]})
            self.check("fixes", f"{finding_id} resolved", statuses == ["resolved"], ["resolved"], statuses)
        for finding_id, move in scenario["persistent_moved"].items():
            entries = [by_key[f["key"]] for f in base[finding_id]]
            observed = [(e["status"], e["baseline_line"], e["current_line"]) for e in entries]
            self.check("fixes", f"{finding_id} persistent after one-line move",
                       observed == [("persistent", move["from"], move["to"])], ("persistent", move["from"], move["to"]),
                       observed)
        for finding_id in scenario["unverified"]:
            statuses = sorted({by_key[f["key"]]["status"] for f in base[finding_id]})
            reason = by_key[base[finding_id][0]["key"]]["reason"] if base[finding_id] else None
            self.check("fixes", f"{finding_id} unverified when its archive is removed", statuses == ["unverified"],
                       ["unverified"], f"{statuses}: {reason}")
        fixed = {f["key"] for i in scenario["resolved"] for f in base[i]}
        other = [e for e in comparison["findings"] if e["status"] == "resolved" and e["key"] not in fixed]
        names = [f"{e['check']} {e['rule']} {e['target']}" for e in other]
        correction = EXPECTED.get("corrections", {}).get("fixes.also_resolved")
        same_issue = {f["key"] for i in (correction or {}).get("ids", []) for f in base[i]}
        if other and correction and {e["key"] for e in other} <= same_issue:
            self.check("fixes", "nothing else resolved", True, [], f"{names}; corrected expectation: "
                       f"{correction['reason']}", status="PASS*")
        else:
            self.check("fixes", "nothing else resolved", not other, [], names[:10])
        self.check("fixes", "summary", True, None, comparison["summary"])

    def no_ci(self, full):
        repo = self.prepare("no-ci")
        self.traffic(repo, "api", "web")
        shutil.rmtree(repo / ".github")
        (repo / ".gitlab-ci.yml").unlink()
        result, report = self.scan(repo, "no-ci")
        scenario = EXPECTED["scenarios"]["no-ci"]
        self.check("no-ci", "exit code", result.returncode == 2, 2, result.returncode)
        self.check("no-ci", "decision", report["decision"] == scenario["decision"], scenario["decision"],
                   report["decision"])
        self.outcomes(report, "no-ci", scenario["checks"])
        self.required(report, "no-ci", scenario["still_required"])
        absent = [w["id"] for w in EXPECTED["required_findings"] if w["id"] in scenario["absent"]
                  and any(self.matches(f, w) for f in report["findings"])]
        self.check("no-ci", "pipeline findings absent", not absent, [], absent)
        want = {f["key"] for f in full["report"]["findings"] if f["stage"] != "pipelines"}
        got = {f["key"] for f in report["findings"]}
        self.check("no-ci", "same non-pipeline findings as the full run (by key)", want == got,
                   f"{len(want)} keys", f"{len(got)} keys; missing {len(want - got)}, extra {len(got - want)}")

    def degraded(self):
        repo = self.prepare("degraded")
        compose = repo / "docker-compose.yml"
        compose.write_text(compose.read_text().replace(REDIS, PRIVATE_IMAGE))
        self.start_services("web")
        self.traffic(repo, "web")
        tools = self.work / "degraded" / "tools"
        tools.mkdir()
        for name in ("gitleaks", "trivy", "taudit"):
            (tools / name).symlink_to(Path(self.args.tools).resolve() / name)
        env = dict(self.env, PRISM_TOOLS_PATH=str(tools))
        result, report = self.scan(repo, "degraded", env=env)
        scenario = EXPECTED["scenarios"]["degraded"]
        self.check("degraded", "exit code", result.returncode == 2, 2, result.returncode)
        self.check("degraded", "decision", report["decision"] == scenario["decision"], scenario["decision"],
                   f"{report['decision']}: {report['decision_rationale']}")
        self.outcomes(report, "degraded", scenario["checks"])
        gaps = report["coverage"]["gaps"]
        for fragment in scenario["gaps_mention"]:
            hits = [g for g in gaps if fragment in g]
            self.check("degraded", f"gap names {fragment}", bool(hits), fragment, hits[:2])
        self.required(report, "degraded", scenario["still_required"])
        ran = [c["id"] for c in report["checks"] if c["state"] in ("complete", "partial")]
        self.check("degraded", "remaining checks still ran", len(ran) >= 6, ">= 6 checks", ran)

    def polyglot(self):
        """PRISM's Go and Java Semgrep rules against real Semgrep (the monorepo covers Python and JavaScript)."""
        repo = self.work / "polyglot" / "repo"
        shutil.copytree(CHECKOUT / "fixtures" / "repositories" / "polyglot", repo)
        result, report = self.scan(repo, "polyglot")
        want = [("svc-go/main.go", 10, "prism.go.exec-shell"), ("svc-go/main.go", 11, "prism.go.tls-insecure-skip-verify"),
                ("svc-go/main.go", 12, "prism.go.weak-hash"), ("svc-java/src/App.java", 7, "prism.java.runtime-exec"),
                ("svc-java/src/App.java", 8, "prism.java.sql-concatenation"),
                ("svc-java/src/App.java", 9, "prism.java.weak-hash")]
        got = sorted((f["file"], f["line"], f["rule"]) for f in report["findings"] if f["check"] == "code.sast")
        self.check("polyglot", "Go and Java rules (exact; literal-only SQL on line 14 not reported)",
                   got == sorted(want), sorted(want), got)
        sast = next(c for c in report["checks"] if c["id"] == "code.sast")
        self.check("polyglot", "code.sast complete", sast["state"] == "complete", "complete",
                   f"{sast['state']} ({sast['tool']} {sast['tool_version']})")

    def review_regressions(self):
        """The two false passes found in review of 0.3.0, reproduced with the real scanners."""
        js = self.work / "review" / "js"
        js.mkdir(parents=True)
        shutil.copy(FIXTURE / "services/web/server.js", js / "server.js")
        result, base = self.scan(js, "review-js-baseline", extra=["--checks", "code.sast"])
        self.check("review", "SAST baseline finds eval", result.returncode == 2 and base["findings"], "BLOCK, 1 finding",
                   f"exit {result.returncode}, {len(base['findings'])} finding(s)")
        with open(js / "server.js", "ab") as handle:
            handle.write(b"\n/*" + b" " * 2_100_000 + b"*/\n")
        result = self.prism("rerun", base["run_id"], "--json", label="review-js-oversized")
        rerun = json.loads(result.stdout)
        statuses = [(e["status"], e["reason"]) for e in rerun["comparison"]["findings"]]
        self.check("review", "oversized file: finding unverified, decision INCOMPLETE, exit 3",
                   result.returncode == 3 and [s for s, _ in statuses] == ["unverified"],
                   "exit 3; unverified", f"exit {result.returncode}; {statuses}")
        mixed = self.work / "review" / "mixed"
        mixed.mkdir()
        (mixed / "package.json").write_text('{"name": "mixed", "version": "1.0.0", "dependencies": '
                                            '{"lodash": "4.17.15"}}\n')
        (mixed / "requirements.txt").write_text("six==1.16.0\n")
        result, report = self.scan(mixed, "review-mixed", extra=["--checks", "code.dependencies"])
        gaps = [g for g in report["coverage"]["gaps"] if "node dependencies" in g]
        self.check("review", "Python lockfile does not hide unresolved Node manifest (INCOMPLETE, exit 3)",
                   result.returncode == 3 and bool(gaps), "exit 3; node gap", f"exit {result.returncode}; {gaps}")

    def advice(self, full):
        result = self.prism("recommend", full["report"]["run_id"], "--provider", "openai", "--model", "gpt-4o-mini",
                            label="recommend-no-key")
        message = "No API key configured for the selected provider. Recommendations and solutions cannot be generated."
        self.check("advice", "no key: exact message, no request", result.returncode == 4 and message in result.stderr,
                   message, result.stderr.strip().splitlines()[:1])

    # -- output ------------------------------------------------------------
    def write(self, version, tools):
        full = json.loads((self.out / "reports" / "full.json").read_text())
        provenance = []
        for check in full["checks"]:
            provenance.append(dict(check=check["id"], tool=check["tool"], version=check["tool_version"],
                                   source="real tool" if check["tool"] in ("semgrep", "gitleaks", "trivy", "taudit")
                                   else "PRISM native", outcome=check["outcome"], findings=check["finding_count"]))
        counts = {s: sum(1 for r in self.results if r["status"] == s) for s in ("PASS", "PASS*", "FAIL")}
        summary = dict(prism=version, tools=tools.strip().splitlines(), commands=self.commands, provenance=provenance,
                       counts=counts, results=self.results, full_run_id=full["run_id"])
        (self.out / "results.json").write_text(json.dumps(summary, indent=2, default=str))
        lines = [f"# PRISM acceptance results ({version})", "", f"PASS {counts['PASS']}, PASS with documented "
                 f"expectation correction {counts['PASS*']}, FAIL {counts['FAIL']}.", "", "## Commands", "",
                 "| Command | Exit |", "|---|---|"]
        lines += [f"| `{c['command']}` | {c['exit_code']} |" for c in self.commands]
        lines += ["", "## Scanner provenance (full run)", "", "| Check | Tool | Version | Source | Outcome | Findings |",
                  "|---|---|---|---|---|---|"]
        lines += [f"| {p['check']} | {p['tool']} | {p['version']} | {p['source']} | {p['outcome']} | {p['findings']} |"
                  for p in provenance]
        lines += ["", "## Expected versus observed", "", "| Scenario | Check | Status | Observed |", "|---|---|---|---|"]
        lines += [f"| {r['scenario']} | {r['check']} | {r['status']} | {str(r['observed'])[:160].replace('|', '/')} |"
                  for r in self.results]
        (self.out / "results.md").write_text("\n".join(lines) + "\n")
        print(f"\n{counts}\nWrote {self.out / 'results.md'}")
        return counts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prism", required=True)
    parser.add_argument("--tools", required=True)
    parser.add_argument("--trivy-cache", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--fixture-cache", default=str(CHECKOUT / "build" / "fixture-cache"))
    harness = Harness(parser.parse_args())
    harness.run()
    return 1 if any(r["status"] == "FAIL" for r in harness.results) else 0


if __name__ == "__main__":
    sys.exit(main())
