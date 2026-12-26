"""Repository-wide scan through the coordinator with deterministic fake scanners.

The fakes run as real subprocesses through PRISM's runner (scrubbed
environment, private working directory), so isolation, exit-code handling and
JSON parsing are exercised. Real-tool results are covered separately by
tests/acceptance/run_acceptance.py.
"""
import json
import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

from prism import service
from prism.advice import providers
from prism.scan import config as project_config
from prism.scan import coordinator
from prism.scan import inventory as inv
from prism.scan import tools
from tests.helpers import REPO, copy_fixture, fake_tools, isolated_home

EXPECTED = json.loads((REPO / "fixtures" / "reports" / "monorepo-expected.json").read_text())
SECRET = EXPECTED["synthetic_secret"]


def prepare(tmp):
    repo = copy_fixture("monorepo", tmp)
    for name in ("api", "web-dev", "web-prod"):
        archive = repo / ".prism" / "images" / f"{name}.tar"
        archive.parent.mkdir(parents=True, exist_ok=True)
        archive.write_bytes(b"fake archive")
    return repo


def checks(report):
    return {c["id"]: c for c in report["checks"]}


def find(report, check, rule, **fields):
    return [f for f in report["findings"] if f["check"] == check and f["rule"] == rule
            and all(f.get(k) == v for k, v in fields.items())]


class Discovery(unittest.TestCase):
    def test_monorepo_inventory_matches_expectations(self):
        root = REPO / "fixtures" / "repositories" / "monorepo"
        inventory, _ = inv.discover(root, project_config.load(root))
        want = EXPECTED["inventory"]
        self.assertEqual(set(inventory["services"]), set(want["services"]))
        for path, service_want in want["services"].items():
            got = inventory["services"][path]
            self.assertEqual(got["languages"], service_want["languages"])
            self.assertEqual(got["manifests"], service_want["manifests"])
            self.assertEqual(got["dockerfiles"], service_want["dockerfiles"])
        self.assertEqual(inventory["ci"], want["ci"])
        images = {i["ref"]: i for i in inventory["images"]}
        self.assertEqual(set(images), set(want["images"]))
        for ref, image_want in want["images"].items():
            self.assertEqual(images[ref]["kinds"], image_want["kinds"], ref)
            self.assertEqual(images[ref]["consumers"], image_want["consumers"], ref)
            if "sources" in image_want:
                self.assertEqual(images[ref]["sources"], image_want["sources"], ref)
            if "dockerfile" in image_want:
                self.assertEqual(images[ref]["dockerfile"], image_want["dockerfile"], ref)
        with isolated_home() as tmp:
            copy = prepare(tmp)
            (copy / "services/web/node_modules/lodash").mkdir(parents=True)
            inventory, _ = inv.discover(copy, project_config.load(copy))
        excluded = {e["path"]: e["reason"] for e in inventory["excluded"]}
        self.assertEqual(excluded["services/web/node_modules"], inv.EXCLUDED_DIRS["node_modules"])
        self.assertIn(".prism", excluded)
        self.assertEqual(set(inventory["services"]), set(want["services"]))

    def test_dockerfile_stages_build_args_and_named_variants(self):
        stages, exposes = inv.parse_dockerfile(
            "ARG BASE=alpine:3.19\nARG TAG\nFROM ${BASE} AS build\nFROM build AS final\nFROM node:${TAG}\n"
            "FROM scratch\nEXPOSE 80\n")
        self.assertTrue(exposes)
        self.assertEqual([(s["image"], s["kind"], s["unresolved"]) for s in stages],
                         [("alpine:3.19", "image", []), ("build", "stage", []), ("node:${TAG}", "image", ["TAG"]),
                          ("scratch", "scratch", [])])

    def test_unresolved_build_argument_and_unbuilt_dockerfile_are_image_gaps(self, ):
        with isolated_home() as tmp:
            root = Path(tmp) / "repo"
            (root / "svc").mkdir(parents=True)
            (root / "svc" / "Dockerfile.worker").write_text("ARG TAG\nFROM python:${TAG}\n")
            inventory, _ = inv.discover(root, project_config.load(root))
            self.assertEqual(inventory["dockerfiles"], ["svc/Dockerfile.worker"])
            self.assertTrue(any("TAG with no default" in g for g in inventory["image_gaps"]))
            self.assertTrue(any("final image was not scanned" in g for g in inventory["image_gaps"]))

    def test_untrusted_project_config_cannot_escape_or_target_remote_hosts(self):
        with isolated_home() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "prism.toml").write_text(
                '[[images.built]]\ndockerfile = "../outside/Dockerfile"\nimage = "x"\n'
                '[[runtime.services]]\nname = "api"\nservice = "."\ntarget = "http://example.com"\n')
            config = project_config.load(root)
            self.assertEqual((config.built, config.runtime), ([], []))
            self.assertEqual(len(config.problems), 2)


class FullScan(unittest.TestCase):
    def test_every_stage_runs_and_one_report_is_saved(self):
        with isolated_home(checks="") as tmp, fake_tools():
            repo = prepare(tmp)
            report = service.scan(repo)
            saved = (Path(tmp) / "home" / "runs" / report["run_id"] / "report.json").read_text()
            self.assertNotIn(SECRET, saved)
            self.assertEqual(service.read(report["run_id"])["run_id"], report["run_id"])
            self.assertEqual([c["id"] for c in report["checks"]], list(coordinator.DEFAULT_CHECKS))
            by_id = checks(report)
            for check_id in ("code.sast", "code.secrets", "code.dependencies", "containers.config",
                             "containers.images", "gha.permissions", "pipelines.taudit"):
                self.assertEqual(by_id[check_id]["outcome"], "findings", check_id)
            self.assertEqual(by_id["runtime.passive"]["outcome"], "incomplete")
            self.assertEqual(report["decision"], "BLOCK")
            self.assertIn("runtime.passive", report["decision_rationale"])
            sast, = find(report, "code.sast", "prism.python.subprocess-shell-true")
            self.assertEqual((sast["file"], sast["line"], sast["service"]), ("services/api/app.py", 9, "services/api"))
            secret, = find(report, "code.secrets", "github-pat")
            self.assertEqual((secret["file"], secret["line"]), ("services/api/settings.py", 3))
            self.assertNotIn(SECRET, json.dumps(secret))
            base, = find(report, "containers.images", "CVE-2021-36159", image_kind="base")
            self.assertEqual(base["consumers"], ["services/api", "services/web"])
            self.assertEqual(base["digest"], EXPECTED["inventory"]["images"][base["image"]]["digest"])
            built = find(report, "containers.images", "CVE-2020-14343", image="prism-fixture-api:dev")
            self.assertEqual([b["layer"] for b in built], ["application"])
            self.assertEqual(find(report, "containers.images", "CVE-2021-36159", image="prism-fixture-api:dev"), [],
                             "base-layer vulnerabilities are reported once, under the base image")
            native, = find(report, "gha.permissions", "gha.permissions.write-all")
            self.assertEqual((native["file"], native["line"]), (".github/workflows/deploy.yml", 8))
            self.assertTrue(find(report, "pipelines.taudit", "over_privileged_identity"))
            self.assertFalse((repo / "audit-trail.jsonl").exists(), "taudit must not write into the repository")
            self.assertEqual(by_id["pipelines.taudit"]["scope"]["files"],
                             [dict(provider="github-actions", path=".github/workflows/deploy.yml"),
                              dict(provider="gitlab-ci", path=".gitlab-ci.yml")])

    def test_built_image_platform_mismatch_is_explained(self):
        for arch, expect_note in (("amd64", False), ("arm64", True)):
            with isolated_home(checks="containers.images") as tmp, fake_tools(control=dict(image_arch=arch)):
                report = service.scan(prepare(tmp))
                notes = [n for n in checks(report)["containers.images"]["notes"] if "is built for" in n]
                self.assertEqual(bool(notes), expect_note, arch)
                if expect_note:
                    self.assertIn('prism-fixture-api:dev is built for linux/arm64, but base images were scanned '
                                  'for linux/amd64', notes[0])
                    self.assertIn('Set platform = "linux/arm64" under [images] in prism.toml.', notes[0])

    def test_repository_without_ci_still_gets_application_and_container_checks(self):
        with isolated_home(checks="") as tmp, fake_tools():
            repo = prepare(tmp)
            with_ci = service.scan(repo)
            shutil.rmtree(repo / ".github")
            (repo / ".gitlab-ci.yml").unlink()
            without_ci = service.scan(repo)
            by_id = checks(without_ci)
            self.assertEqual(by_id["gha.permissions"]["outcome"], "not-applicable")
            self.assertEqual(by_id["pipelines.taudit"]["outcome"], "not-applicable")
            keep = {f["key"] for f in with_ci["findings"] if f["stage"] != "pipelines"}
            self.assertEqual(keep, {f["key"] for f in without_ci["findings"]})
            self.assertEqual(without_ci["decision"], "BLOCK")

    def test_degraded_tools_images_and_runtime_are_specific_gaps(self):
        with isolated_home(checks="") as tmp, fake_tools("gitleaks", "trivy", "taudit"):
            repo = prepare(tmp)
            compose = repo / "docker-compose.yml"
            compose.write_text(compose.read_text().replace(
                "redis:6.0.5-alpine@sha256:b7561e4e994ab52cb2062b9c3e943ab2af3287caf9d9aeb6719acc77013769a5",
                "ghcr.io/prism-fixture/private-cache:1.0"))
            report = service.scan(repo)
            by_id = checks(report)
            self.assertEqual(by_id["code.sast"]["state"], "missing-tool")
            self.assertIn("semgrep is not installed", by_id["code.sast"]["reason"])
            self.assertEqual(by_id["containers.images"]["outcome"], "incomplete")
            failed = [t for t in by_id["containers.images"]["targets"] if t["state"] != "complete"]
            self.assertEqual([t["id"] for t in failed], ["ghcr.io/prism-fixture/private-cache:1.0"])
            self.assertIn("not accessible", failed[0]["reason"])
            self.assertEqual(by_id["runtime.passive"]["outcome"], "incomplete")
            self.assertTrue(any("is not reachable" in g for g in by_id["runtime.passive"]["gaps"]))
            for check_id in ("code.secrets", "code.dependencies", "containers.config", "gha.permissions"):
                self.assertEqual(by_id[check_id]["outcome"], "findings", check_id)
            self.assertEqual(report["decision"], "BLOCK")
            gaps = " ".join(report["coverage"]["gaps"])
            for fragment in ("semgrep", "private-cache", "api"):
                self.assertIn(fragment, gaps)

    def test_fixes_resolve_moves_persist_and_lost_coverage_is_unverified(self):
        with isolated_home(checks="") as tmp, fake_tools():
            repo = prepare(tmp)
            base = service.scan(repo)
            app = repo / "services/api/app.py"
            app.write_text(app.read_text().replace(
                'subprocess.call("generate-report " + name, shell=True)', 'subprocess.call(["generate-report", name])'))
            workflow = repo / ".github/workflows/deploy.yml"
            workflow.write_text(workflow.read_text().replace("permissions: write-all", "permissions:\n      contents: read"))
            server = repo / "services/web/server.js"
            server.write_text(server.read_text().replace("function calculate", "// calculator\nfunction calculate"))
            (repo / ".prism/images/api.tar").unlink()
            rerun = service.rerun(base["run_id"])
            status = {(e["check"], e["rule"], e["target"]): e for e in rerun["comparison"]["findings"]}
            self.assertEqual(status[("code.sast", "prism.python.subprocess-shell-true", "services/api/app.py")]["status"],
                             "resolved")
            self.assertEqual(status[("gha.permissions", "gha.permissions.write-all",
                                     ".github/workflows/deploy.yml")]["status"], "resolved")
            moved = status[("code.sast", "prism.javascript.eval-dynamic", "services/web/server.js")]
            self.assertEqual((moved["status"], moved["baseline_line"], moved["current_line"]), ("persistent", 5, 6))
            lost = status[("containers.images", "CVE-2020-14343", "prism-fixture-api:dev")]
            self.assertEqual(lost["status"], "unverified")
            self.assertIn("archive .prism/images/api.tar was not found", lost["reason"])
            secret = status[("code.secrets", "github-pat", "services/api/settings.py")]
            self.assertEqual(secret["status"], "persistent")

    def test_missing_scanner_on_rerun_leaves_findings_unverified(self):
        with isolated_home(checks="") as tmp:
            repo = prepare(tmp)
            with fake_tools():
                base = service.scan(repo)
            with fake_tools("semgrep", "gitleaks", "taudit"):
                rerun = service.rerun(base["run_id"])
            for entry in rerun["comparison"]["findings"]:
                if entry["check"] in ("code.dependencies", "containers.config", "containers.images"):
                    self.assertEqual(entry["status"], "unverified", entry)
                    self.assertIn("trivy is not installed", entry["reason"])


class FixEvidence(unittest.TestCase):
    """A finding resolves only when the rerun's tool examined the affected file (review of 0.3.0)."""

    def status(self, rerun, check, target):
        entry, = [e for e in rerun["comparison"]["findings"] if e["check"] == check and e["target"] == target]
        return entry

    def test_sast_file_pushed_over_the_size_limit_is_unverified_not_resolved(self):
        with isolated_home(checks="code.sast") as tmp, fake_tools():
            repo = Path(tmp) / "js"
            repo.mkdir()
            shutil.copy(REPO / "fixtures/repositories/monorepo/services/web/server.js", repo / "server.js")
            base = service.scan(repo)
            self.assertEqual(base["decision"], "BLOCK")
            with open(repo / "server.js", "ab") as handle:
                handle.write(b"\n/*" + b" " * 2_100_000 + b"*/\n")
            rerun = service.rerun(base["run_id"])
            entry = self.status(rerun, "code.sast", "server.js")
            self.assertEqual(entry["status"], "unverified")
            self.assertIn("2,000,000-byte limit", entry["reason"])
            self.assertEqual(rerun["decision"], "INCOMPLETE")
            check, = rerun["checks"]
            self.assertEqual((check["scope"]["files_eligible"], check["scope"]["files_scanned"]), (1, 0))

    def test_sast_resolution_needs_the_file_in_semgreps_scanned_list(self):
        from prism.contracts import compare
        with isolated_home(checks="code.sast") as tmp, fake_tools():
            repo = Path(tmp) / "js"
            repo.mkdir()
            shutil.copy(REPO / "fixtures/repositories/monorepo/services/web/server.js", repo / "server.js")
            base = service.scan(repo)
            (repo / "server.js").write_text((repo / "server.js").read_text().replace("eval(expression)", "0"))
            rerun = service.scan(repo)
            self.assertEqual(compare.compare(base, rerun)["findings"][0]["status"], "resolved")
            rerun["checks"][0]["scope"]["scanned"] = []
            entry = compare.compare(base, rerun)["findings"][0]
            self.assertEqual(entry["status"], "unverified")
            self.assertIn("did not report scanning server.js", entry["reason"])

    def test_semgrep_builtin_ignores_are_recorded_exclusions_and_repository_ignores_are_gaps(self):
        with isolated_home(checks="code.sast") as tmp, fake_tools():
            repo = Path(tmp) / "repo"
            (repo / "tests" / "unit").mkdir(parents=True)
            (repo / "app.py").write_text("print('ok')\n")
            (repo / "tests" / "test_app.py").write_text("import subprocess\nsubprocess.call('x', shell=True)\n")
            (repo / "tests" / "unit" / "test_core.py").write_text("print('ok')\n")
            check, = service.scan(repo)["checks"]
            self.assertEqual(check["state"], "complete")
            self.assertEqual(check["gaps"], [])
            excluded = {t["id"]: t["state"] for t in check["targets"]}
            self.assertEqual(excluded, {"tests/test_app.py": "excluded", "tests/unit/test_core.py": "excluded"})
            self.assertTrue(any("built-in ignore list" in n for n in check["notes"]))
            (repo / ".semgrepignore").write_text("tests/\n")
            check, = service.scan(repo)["checks"]
            self.assertEqual(check["outcome"], "incomplete")
            self.assertTrue(any("repository's .semgrepignore" in g for g in check["gaps"]))

    @mock.patch.dict(os.environ)
    def test_secret_file_pushed_over_the_size_limit_is_unverified(self):
        os.environ.pop("PRISM_SECRET_MAX_FILE_MB", None)
        with isolated_home(checks="code.secrets") as tmp, fake_tools():
            repo = Path(tmp) / "repo"
            repo.mkdir()
            shutil.copy(REPO / "fixtures/repositories/monorepo/services/api/settings.py", repo / "settings.py")
            base = service.scan(repo)
            with open(repo / "settings.py", "ab") as handle:
                handle.write(b"#" + b" " * 10_500_000 + b"\n")
            entry = self.status(service.rerun(base["run_id"]), "code.secrets", "settings.py")
            self.assertEqual(entry["status"], "unverified")
            self.assertIn("10 MB limit", entry["reason"])
            with mock.patch.dict(os.environ, PRISM_SECRET_MAX_FILE_MB="32"):
                check, = service.rerun(base["run_id"])["checks"]
                self.assertEqual(check["scope"]["max_file_mb"], 32)
                self.assertEqual(check["state"], "complete")
            with mock.patch.dict(os.environ, PRISM_SECRET_MAX_FILE_MB="0"):
                check, = service.rerun(base["run_id"])["checks"]
                self.assertEqual(check["state"], "failed")

    def test_resolved_python_lockfile_does_not_cover_unresolved_node_manifest(self):
        for files, decision in ((("package.json", "requirements.txt"), "INCOMPLETE"), (("package.json",), "INCOMPLETE"),
                                (("requirements.txt",), "PASS")):
            with self.subTest(files=files), isolated_home(checks="code.dependencies") as tmp, fake_tools():
                repo = Path(tmp) / "mixed"
                repo.mkdir()
                for name in files:
                    (repo / name).write_text('{"name": "m", "dependencies": {"left-pad": "^1.0.0"}}\n'
                                             if name == "package.json" else "six==1.16.0\n")
                report = service.scan(repo)
                self.assertEqual(report["decision"], decision)
                if "package.json" in files:
                    self.assertTrue(any("node dependencies of" in g for g in report["coverage"]["gaps"]))

    def test_range_in_partially_assessed_requirements_cannot_verify_fix(self):
        with isolated_home(checks="code.dependencies") as tmp, fake_tools():
            repo = tmp / "project"
            repo.mkdir()
            path = repo / "requirements.txt"
            path.write_text("PyYAML==5.3\nsix==1.16.0\n")
            base = service.scan(repo)
            self.assertEqual(base["decision"], "BLOCK")
            for declaration in ("PyYAML>=5.3", "PyYAML", "PyYAML==5.*", "-r sub.txt"):
                path.write_text(declaration + "\nsix==1.16.0\n")
                current = service.rerun(base["run_id"])
                self.assertEqual(current["decision"], "INCOMPLETE")
                self.assertIn("requirements.txt", str(current["coverage"]["gaps"]))
                self.assertEqual({e["status"] for e in current["comparison"]["findings"]}, {"unverified"})
            path.write_text("PyYAML==6.0.2\nsix==1.16.0\n")
            fixed = service.rerun(base["run_id"])
            self.assertEqual(fixed["decision"], "PASS")
            self.assertEqual({e["status"] for e in fixed["comparison"]["findings"]}, {"resolved"})

    def test_deno_inputs_stay_uncovered_alongside_resolved_python(self):
        with isolated_home(checks="") as tmp, fake_tools():
            repo = tmp / "mixed"
            repo.mkdir()
            (repo / "deno.jsonc").write_text('{"imports":{"test":"npm:test@1.0.0"}}')
            (repo / "deno.lock").write_text("{}")
            (repo / "requirements.txt").write_text("six==1.16.0")
            report = service.scan(repo)
            self.assertEqual(report["decision"], "INCOMPLETE")
            checks = {c["id"]: c for c in report["checks"]}
            self.assertEqual(checks["code.secrets"]["outcome"], "clean")
            targets = {t["id"]: t["state"] for t in checks["code.dependencies"]["targets"]}
            self.assertEqual(targets, {"deno.jsonc": "skipped", "deno.lock": "skipped", "requirements.txt": "complete"})

    def test_dependency_resolution_needs_the_lockfile_among_trivys_targets(self):
        from prism.contracts import compare
        with isolated_home(checks="code.dependencies") as tmp, fake_tools():
            repo = prepare(tmp)
            base = service.scan(repo)
            rerun = service.scan(repo)
            check, = rerun["checks"]
            check["targets"] = [t for t in check["targets"] if t["id"] != "services/web/package-lock.json"]
            rerun["findings"] = [f for f in rerun["findings"] if f["file"] != "services/web/package-lock.json"]
            statuses = {e["status"] for e in compare.compare(base, rerun)["findings"]
                        if e["target"] == "services/web/package-lock.json"}
            self.assertEqual(statuses, {"unverified"})


class AdapterFailures(unittest.TestCase):
    def test_secret_scan_uses_memory_even_before_cleanup(self):
        with isolated_home(checks="code.secrets") as tmp, fake_tools():
            repo = tmp / "project"
            repo.mkdir()
            (repo / "token.txt").write_text(SECRET)
            run = tools.run

            def observe(argv, workdir, *args, **kwargs):
                if "--report-path" not in argv:
                    return run(argv, workdir, *args, **kwargs)
                self.assertEqual(argv[argv.index("--report-path") + 1], "-")
                with mock.patch("tempfile.TemporaryFile", side_effect=AssertionError("disk-backed capture")):
                    result = run(argv, workdir, *args, **kwargs)
                self.assertIn(SECRET.encode(), result.stdout)
                self.assertTrue(all(SECRET.encode() not in p.read_bytes() for p in workdir.rglob("*") if p.is_file()))
                return result

            with mock.patch.object(tools, "run", observe):
                report = service.scan(repo)
            self.assertEqual(report["decision"], "BLOCK")
            self.assertNotIn(SECRET, json.dumps(report))

    def test_findings_exit_code_is_not_a_crash_and_crash_is_recorded(self):
        with isolated_home(checks="code.sast,code.secrets") as tmp, \
                fake_tools(control=dict(gitleaks_exit_on_leak=True, semgrep="crash")):
            report = service.scan(prepare(tmp))
            by_id = checks(report)
            self.assertEqual(by_id["code.secrets"]["outcome"], "findings")
            self.assertEqual(by_id["code.secrets"]["exit_codes"], [1])
            self.assertEqual(by_id["code.sast"]["state"], "failed")
            self.assertIn("out of memory", by_id["code.sast"]["reason"])

    def test_semgrep_version_probe_gets_the_same_ca_bundle_as_the_scan(self):
        with isolated_home(checks="code.sast") as tmp, fake_tools(control=dict(semgrep="needs-ca-bundle")):
            repo = prepare(tmp)
            bundle = Path(tmp) / "cert.pem"
            bundle.write_text("")
            environ = {k: v for k, v in os.environ.items() if k != "SSL_CERT_FILE"}
            with mock.patch.dict(os.environ, environ, clear=True), \
                    mock.patch.object(tools, "SYSTEM_CA_BUNDLE", str(bundle)):
                check, = service.scan(repo)["checks"]
            self.assertEqual(check["state"], "complete")
            self.assertEqual(check["tool_version"], "1.190.0")
            with mock.patch.dict(os.environ, environ, clear=True), \
                    mock.patch.object(tools, "SYSTEM_CA_BUNDLE", str(Path(tmp) / "absent.pem")):
                check, = service.scan(repo)["checks"]
            self.assertEqual(check["state"], "missing-tool")
            self.assertIn("empty trust anchors", check["reason"])

    def test_adapter_defect_does_not_stop_remaining_checks(self):
        with isolated_home(checks="") as tmp, fake_tools(), \
                mock.patch("prism.scan.checks.sast.run", side_effect=KeyError("boom")):
            report = service.scan(prepare(tmp))
            by_id = checks(report)
            self.assertEqual(by_id["code.sast"]["state"], "failed")
            self.assertIn("PRISM adapter error", by_id["code.sast"]["reason"])
            self.assertEqual(by_id["code.secrets"]["outcome"], "findings")

    def test_advisory_freshness(self):
        for state, expected_state, fragment in (("stale", "partial", "days old"), ("missing", "failed", "prism tools --update")):
            with self.subTest(state=state), isolated_home(checks="code.dependencies") as tmp, \
                    fake_tools(control=dict(trivy_db=state)):
                check, = service.scan(prepare(tmp))["checks"]
                self.assertEqual(check["state"], expected_state)
                self.assertIn(fragment, " ".join(check["gaps"]) + (check["reason"] or ""))

    def test_mixed_supported_and_unsupported_language_is_incomplete(self):
        with isolated_home(checks="code.sast") as tmp, fake_tools():
            repo = tmp / "mixed"
            repo.mkdir()
            (repo / "main.py").write_text("VALUE = 1\n", encoding="utf-8")
            (repo / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            report = service.scan(repo)
            self.assertEqual(report["decision"], "INCOMPLETE")
            self.assertEqual(report["coverage"]["state"], "partial")
            check, = report["checks"]
            self.assertEqual(check["outcome"], "incomplete")
            self.assertIn("rust", " ".join(check["gaps"]).lower())


class Advice(unittest.TestCase):
    def test_full_report_evidence_contains_no_repository_text(self):
        with isolated_home(checks="") as tmp, fake_tools():
            report = service.scan(prepare(tmp))
        text = json.dumps(providers.request_body(report, "openai", "m"))
        for value in (SECRET, "services/api", "app.py", "settings.py", "lodash", "PyYAML", "prism-fixture-api",
                      "alpine:3.12.0", "deploy.yml", "GITHUB_TOKEN", str(report["project"]["root"])):
            self.assertNotIn(value, text)
        items = providers.evidence(report)
        self.assertEqual(len(items), len(report["findings"]))
        rules = {(i["check"], i["rule"]) for i in items}
        self.assertIn(("code.sast", "prism.python.subprocess-shell-true"), rules)
        self.assertIn(("containers.images", "CVE-2021-36159"), rules)
        self.assertNotIn(providers.UNRECOGNIZED, {i["rule"] for i in items})


if __name__ == "__main__":
    unittest.main()
