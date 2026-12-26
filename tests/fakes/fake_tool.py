"""Deterministic stand-ins for semgrep, gitleaks, trivy and taudit.

Each emits the JSON shape its real tool emitted for the monorepo fixture
(captured from Semgrep 1.190.0, Gitleaks 8.30.1, Trivy 0.77.0 and taudit
1.3.3), driven by the files it is pointed at. FAKE_* environment variables are
not passed through PRISM's scrubbed environment, so behavior switches are
written to a control file whose path the generated wrapper script sets in
PRISM_FAKE_CONTROL.
"""
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

CONTROL = Path(os.environ.get("PRISM_FAKE_CONTROL", "/nonexistent"))
BASE_LAYER = "sha256:" + "b" * 64
APP_LAYER = "sha256:" + "a" * 64
PY_VULNS = {("pyyaml", "5.3"): ("CVE-2020-14343", "CRITICAL", "5.4"), ("requests", "2.19.0"): ("CVE-2018-18074", "HIGH",
                                                                                              "2.20.0")}
NPM_VULNS = {("lodash", "4.17.15"): ("CVE-2020-8203", "HIGH", "4.17.19")}


def control():
    try:
        return json.loads(CONTROL.read_text())
    except (OSError, ValueError):
        return {}


def files(root):
    for directory, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".prism")]
        for name in names:
            yield Path(directory) / name


def vuln(vid, pkg, version, severity, fixed, layer=None, path=None):
    item = dict(VulnerabilityID=vid, PkgName=pkg, InstalledVersion=version, FixedVersion=fixed, Severity=severity,
                Title=f"{pkg}: advisory {vid}", PrimaryURL=f"https://avd.aquasec.com/nvd/{vid.lower()}")
    if layer:
        item["Layer"] = dict(DiffID=layer)
    if path:
        item["PkgPath"] = path
    return item


def semgrep(args):
    if control().get("semgrep") == "needs-ca-bundle" and not os.environ.get("SSL_CERT_FILE"):
        print("Fatal error: ca-certs: empty trust anchors", file=sys.stderr)
        return 2
    if args[:1] == ["--version"]:
        print("1.190.0")
        return 0
    if control().get("semgrep") == "crash":
        print("Fatal error: out of memory", file=sys.stderr)
        return 2
    root = Path(args[-1])
    limit = int(args[args.index("--max-target-bytes") + 1]) if "--max-target-bytes" in args else 1_000_000
    results, scanned, skipped = [], [], []
    for path in files(root):
        if path.suffix not in (".py", ".js"):
            continue
        parts = path.relative_to(root).parts
        if "tests" in parts:
            ignored = str(root.joinpath(*parts[:parts.index("tests") + 1]))
            if not any(s["path"] == ignored for s in skipped):
                skipped.append(dict(path=ignored, reason="semgrepignore_patterns_match"))
            continue
        if path.name.endswith(".min.js"):
            skipped.append(dict(path=str(path), reason="semgrepignore_patterns_match"))
            continue
        if path.stat().st_size > limit:
            skipped.append(dict(path=str(path), reason="exceeded_size_limit"))
            continue
        scanned.append(str(path))
        text = path.read_text()
        for needle, rule in (("shell=True", "prism.python.subprocess-shell-true"),
                             ("eval(", "prism.javascript.eval-dynamic")):
            if (path.suffix == ".py") != (rule.startswith("prism.python")):
                continue
            for match in re.finditer(r"^.*" + re.escape(needle) + r".*$", text, re.M):
                line = text.count("\n", 0, match.start()) + 1
                start = match.start() + len(match.group(0)) - len(match.group(0).lstrip())
                results.append(dict(check_id=f"tmp.rules.{rule}", path=str(path),
                                    start=dict(line=line, col=1, offset=start), end=dict(line=line, offset=match.end()),
                                    extra=dict(severity="ERROR", lines="requires login", metadata={})))
    paths = dict(scanned=scanned, skipped=skipped) if "--verbose" in args else dict(scanned=scanned)
    print(json.dumps(dict(results=results, errors=[], paths=paths)))
    return 0


def gitleaks(args):
    if args[:1] == ["version"]:
        print("8.30.1")
        return 0
    root = Path(args[1])
    assert args[args.index("--report-path") + 1] == "-"
    limit = float(args[args.index("--max-target-megabytes") + 1]) * 1_000_000 if "--max-target-megabytes" in args \
        else float("inf")
    leaks = []
    for path in files(root):
        if path.stat().st_size > limit:
            continue
        try:
            text = path.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        for match in re.finditer(r"ghp_[0-9A-Za-z]{36}", text):
            leaks.append(dict(RuleID="github-pat", Description="Uncovered a GitHub Personal Access Token.",
                              File=str(path), StartLine=text.count("\n", 0, match.start()) + 1, Secret=match.group(0),
                              Match=f'GITHUB_TOKEN = "{match.group(0)}"', Fingerprint="ignored"))
    print(json.dumps(leaks))
    print("leaks found: %d" % len(leaks), file=sys.stderr)
    return 1 if leaks and control().get("gitleaks_exit_on_leak") else 0


def trivy(args):
    if args[:1] == ["--version"]:
        print("Version: 0.77.0")
        return 0
    command = args[0]
    if command == "version":
        state = control().get("trivy_db", "fresh")
        if state == "missing":
            print(json.dumps(dict(Version="0.77.0")))
            return 0
        updated = datetime.now(timezone.utc) - (timedelta(days=30) if state == "stale" else timedelta(hours=2))
        print(json.dumps(dict(Version="0.77.0", VulnerabilityDB=dict(Version=2, UpdatedAt=updated.isoformat(),
                                                                       NextUpdate=updated.isoformat()))))
        return 0
    if command == "fs":
        root = Path(args[-1])
        results = []
        for path in sorted(files(root)):
            relative = path.relative_to(root).as_posix()
            if path.name == "requirements.txt":
                packages = [l.split("==") for l in path.read_text().splitlines() if "==" in l]
                vulns = [vuln(PY_VULNS[(n.lower(), v)][0], n, v, *PY_VULNS[(n.lower(), v)][1:])
                         for n, v in packages if (n.lower(), v) in PY_VULNS]
                results.append(dict(Target=relative, Class="lang-pkgs", Type="pip",
                                    Packages=[dict(Name=n, Version=v) for n, v in packages], Vulnerabilities=vulns))
            elif path.name == "package-lock.json":
                lock = json.loads(path.read_text())
                packages = [(k.split("node_modules/")[-1], v["version"]) for k, v in lock.get("packages", {}).items() if k]
                vulns = [vuln(NPM_VULNS[p][0], p[0], p[1], *NPM_VULNS[p][1:]) for p in packages if p in NPM_VULNS]
                results.append(dict(Target=relative, Class="lang-pkgs", Type="npm",
                                    Packages=[dict(Name=n, Version=v) for n, v in packages], Vulnerabilities=vulns))
        print(json.dumps(dict(SchemaVersion=2, Results=results)))
        return 0
    if command == "config":
        root = Path(args[-1])
        results = []
        for path in sorted(files(root)):
            relative = path.relative_to(root).as_posix()
            if path.suffix == ".yaml" and "kind: Deployment" in path.read_text():
                results.append(dict(Target=relative, Class="config", Type="kubernetes", Misconfigurations=[]))
                continue
            if not path.name.startswith("Dockerfile"):
                continue
            misconfigs = []
            if "USER " not in path.read_text():
                misconfigs.append(dict(ID="DS-0002", Title="Image user should not be 'root'", Severity="HIGH",
                                       Message="Specify at least 1 USER command in Dockerfile with non-root user as "
                                               "argument", Resolution="Add 'USER <non root user name>' line to the "
                                                                      "Dockerfile", Status="FAIL", CauseMetadata={}))
            results.append(dict(Target=relative, Class="config", Type="dockerfile", Misconfigurations=misconfigs))
        print(json.dumps(dict(SchemaVersion=2, Results=results)))
        return 0
    if command == "image":
        if "--download-db-only" in args:
            return 0
        if "--input" in args:
            archive = args[args.index("--input") + 1]
            name = Path(archive).stem
            vulns = [vuln("CVE-2021-36159", "apk-tools", "2.10.5-r1", "CRITICAL", "2.10.7-r0", BASE_LAYER)]
            app = [vuln("CVE-2020-14343", "PyYAML", "5.3", "CRITICAL", "5.4", APP_LAYER, "usr/lib/PyYAML/METADATA")] \
                if name == "api" else [vuln("CVE-2020-8203", "lodash", "4.17.15", "HIGH", "4.17.19", APP_LAYER,
                                            "srv/node_modules/lodash/package.json")]
            print(json.dumps(dict(SchemaVersion=2, Metadata=dict(ImageID="sha256:" + name.ljust(64, "0")[:64],
                                                                 DiffIDs=[BASE_LAYER, APP_LAYER],
                                                                 ImageConfig=dict(os="linux", architecture=control()
                                                                                  .get("image_arch", "amd64")),
                                                                 OS=dict(Family="alpine", Name="3.12.0", EOSL=True)),
                                  Results=[dict(Target="os", Class="os-pkgs", Type="alpine", Vulnerabilities=vulns),
                                           dict(Target="lang", Class="lang-pkgs", Vulnerabilities=app)])))
            return 0
        reference = args[-1]
        if "private" in reference or reference in control().get("inaccessible", []):
            print(f"FATAL\tFatal error\timage scan error: unable to find the specified image \"{reference}\": "
                  "UNAUTHORIZED: authentication required", file=sys.stderr)
            return 1
        digest = reference.split("@", 1)[1] if "@" in reference else "sha256:" + "c" * 64
        print(json.dumps(dict(SchemaVersion=2, Metadata=dict(RepoDigests=[reference.split(":")[0] + "@" + digest],
                                                             DiffIDs=[BASE_LAYER],
                                                             OS=dict(Family="alpine", Name="3.12.0", EOSL=True)),
                              Results=[dict(Target="os", Class="os-pkgs", Type="alpine", Vulnerabilities=[
                                  vuln("CVE-2021-36159", "apk-tools", "2.10.5-r1", "CRITICAL", "2.10.7-r0",
                                       BASE_LAYER)])])))
        return 0
    return 2


def taudit(args):
    if args[:1] == ["--version"]:
        print("taudit 1.3.3")
        return 0
    path = Path(args[-1])
    Path("audit-trail.jsonl").write_text("{}\n")
    text = path.read_text()
    findings, nodes = [], []

    def node(kind, name, **metadata):
        nodes.append(dict(id=len(nodes), kind=kind, name=name, metadata=metadata))
        return len(nodes) - 1

    if control().get("taudit_graph", True) and path.parent.name == "workflows":
        import hashlib
        import yaml
        workflow = yaml.safe_load(text) or {}
        jobs = workflow.get("jobs") if isinstance(workflow.get("jobs"), dict) else {}
        grants = []
        if workflow.get("permissions") == "write-all":
            inheriting = [j for j, body in jobs.items() if isinstance(body, dict) and "permissions" not in body]
            if inheriting:
                grants.append(("GITHUB_TOKEN", inheriting))
        grants += [(f"GITHUB_TOKEN ({j})", [j]) for j, body in jobs.items()
                   if isinstance(body, dict) and body.get("permissions") == "write-all"]
        for identity, names in grants:
            involved = [node("identity", identity, permissions="write-all", identity_scope="broad")]
            involved += [node("step", f"{j}[0]", job_name=j) for j in names]
            findings.append(dict(rule_id="over_privileged_identity", severity="high", category="over_privileged_identity",
                                 nodes_involved=involved,
                                 message=f"{identity} has broad scope (permissions: 'write-all')",
                                 fingerprint=hashlib.md5(f"{path.name}:{identity}".encode()).hexdigest(),
                                 recommendation=dict(type="reduce_permissions", current="write-all",
                                                     minimum="{ contents: read }")))
    elif "write-all" in text:
        findings.append(dict(rule_id="over_privileged_identity", severity="high", category="over_privileged_identity",
                             message="GITHUB_TOKEN (deploy) has broad scope (permissions: 'write-all')",
                             fingerprint="c287c608dfa684435f2113394d519ca3",
                             recommendation=dict(text="Reduce token scope")))
    if "image:" in text:
        findings.append(dict(rule_id="unpinned_action", severity="high", category="unpinned_action",
                             message="python:3.12 is not pinned to a SHA digest", fingerprint="4b1f64e129be0a997b265a4d0c1d2863"))
    print(json.dumps(dict(schema_version="1.0.0", graph=dict(nodes=nodes), findings=findings,
                          summary=dict(completeness="complete"))))
    return 0


if __name__ == "__main__":
    tool = Path(sys.argv[1]).name
    sys.exit(dict(semgrep=semgrep, gitleaks=gitleaks, trivy=trivy, taudit=taudit)[tool](sys.argv[2:]))
