"""Dependency vulnerabilities from manifests and lockfiles, using Trivy's filesystem scanner.

Coverage is tracked per service and ecosystem: a resolved Python lockfile does
not stand in for an unresolved package.json in the same service.
"""
import fnmatch
import re
import tempfile
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from prism.scan import inventory as inv
from prism.scan import tools
from prism.scan.checks import Check, priority
from prism.scan.checks import trivy

VERSION = "3"
ECOSYSTEM_FILES = {
    "deno": ("deno.json", "deno.jsonc", "deno.lock"),
    "python": ("requirements*.txt", "Pipfile", "Pipfile.lock", "poetry.lock", "pyproject.toml", "setup.py", "uv.lock"),
    "node": ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"),
    "go": ("go.mod", "go.sum"),
    "java": ("pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile"),
    "ruby": ("Gemfile", "Gemfile.lock"),
    "php": ("composer.json", "composer.lock"),
    "rust": ("Cargo.toml", "Cargo.lock"),
    "dotnet": ("*.csproj", "packages.lock.json"),
    "elixir": ("mix.lock",),
    "dart": ("pubspec.lock",),
    "swift": ("Package.resolved",),
    "cpp": ("conan.lock",),
}
TRIVY_TYPES = {"pip": "python", "pipenv": "python", "poetry": "python", "uv": "python", "python-pkg": "python",
               "npm": "node", "yarn": "node", "pnpm": "node", "bun": "node", "node-pkg": "node", "gomod": "go",
               "gobinary": "go", "pom": "java", "gradle": "java", "jar": "java", "sbt": "java", "bundler": "ruby",
               "gemspec": "ruby", "composer": "php", "cargo": "rust", "rustbinary": "rust", "nuget": "dotnet",
               "dotnet-core": "dotnet", "packages-props": "dotnet", "hex": "elixir", "pub": "dart",
               "swift": "swift", "cocoapods": "swift", "conan": "cpp"}


def ecosystem(path, trivy_type=None):
    name = path.rsplit("/", 1)[-1]
    for eco, patterns in ECOSYSTEM_FILES.items():
        if any(fnmatch.fnmatchcase(name, p) for p in patterns):
            return eco
    return TRIVY_TYPES.get(trivy_type or "", trivy_type or "unknown")


def _requirements_gap(root, target, packages):
    """Require a concrete pin and matching scanner evidence for each declaration."""
    assessed = {(canonicalize_name(p["Name"]), p["Version"]) for p in packages
                if p.get("Name") and p.get("Version")}
    try:
        content = inv._read(root / target)
    except (OSError, ValueError):
        return "PRISM could not read all requirement declarations to verify their versions"
    for number, line in enumerate(re.sub(r"\\\r?\n", " ", content).splitlines(), 1):
        line = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
        if not line:
            continue
        declaration = re.split(r"\s+--hash(?:=|\s)", line, maxsplit=1)[0]
        try:
            requirement = Requirement(declaration)
        except InvalidRequirement:
            return f"requirement or pip directive on logical line {number} could not be verified"
        pins = [s.version for s in requirement.specifier if s.operator in ("==", "===") and "*" not in s.version]
        if len(pins) != 1 or (canonicalize_name(requirement.name), pins[0]) not in assessed:
            return f"{requirement.name} on logical line {number} has no exact installed version verified by Trivy"
    return None


def run(root, inventory):
    check = Check("code.dependencies", "code", "Dependency vulnerabilities", VERSION, "trivy")
    manifests = inventory["manifests"]
    check.scope = dict(manifests=manifests)
    if not manifests:
        check.fail("not-applicable", "no dependency manifests or lockfiles were found")
        return check
    supported = []
    for path in manifests:
        if ecosystem(path) == "deno":
            check.target(path, "manifest", "skipped", "Deno dependencies are outside this adapter’s coverage")
        else:
            supported.append(path)
    if not supported:
        return check
    located = tools.locate("trivy")
    check.tool_version = located.version
    if not located.usable:
        check.fail("missing-tool", located.problem)
        return check
    with tempfile.TemporaryDirectory(prefix="prism-trivy-") as tmp:
        workdir = Path(tmp)
        advisory, problem, stale = trivy.advisory_status(located, workdir)
        check.scope["advisories"] = advisory
        if problem:
            check.fail("failed", problem)
            return check
        arguments = ["fs", "--scanners", "vuln", "--list-all-pkgs", "--skip-db-update", "--skip-java-db-update",
                     "--offline-scan"]
        for entry in inventory["excluded"]:
            arguments += ["--skip-dirs", str(root / entry["path"])]
        data, result = trivy.run_json(located, [*arguments, str(root)], workdir)
    check.exit_codes.append(result.exit_code)
    if result.timed_out:
        check.fail("failed", f"trivy did not finish within {trivy.TIMEOUT} seconds")
        return check
    if data is None:
        check.fail("failed", f"trivy exited {result.exit_code}: {tools.first_error_line(result.stderr)}")
        return check
    if stale:
        check.gap(stale)
    resolved = set()
    requirements = {p for p in supported if fnmatch.fnmatchcase(Path(p).name, "requirements*.txt")}
    for item in data.get("Results") or []:
        if item.get("Class") != "lang-pkgs":
            continue
        target = trivy.relative(item.get("Target", ""), root)
        resolved.add((inv.service_for(target, inventory), ecosystem(target, item.get("Type"))))
        packages = item.get("Packages") or []
        reason = None
        details = {}
        if target in requirements:
            requirements.remove(target)
            reason = _requirements_gap(root, target, packages)
            details["pins_verified"] = reason is None
        check.target(target, "lockfile", "partial" if reason else "complete", reason,
                     ecosystem=item.get("Type"), packages=len(packages), **details)
        service = inv.service_for(target, inventory)
        for vuln in item.get("Vulnerabilities") or []:
            package = vuln.get("PkgName", "?")
            rule = vuln.get("VulnerabilityID", "unknown")
            fixed = vuln.get("FixedVersion") or None
            title = vuln.get("Title") or rule
            check.finding(rule, target, f"pkg={package.lower()};path={vuln.get('PkgPath') or ''}",
                          priority(vuln.get("Severity")), title,
                          f"{package} {vuln.get('InstalledVersion')} in {target} is affected by {rule} "
                          f"({vuln.get('Severity')}). " + (f"Fixed in {fixed}." if fixed else "No fixed version is "
                                                           "published."),
                          file=target, line=None, service=service, severity=vuln.get("Severity"),
                          remedy=(f"Upgrade {package} to {fixed} or later and regenerate the lockfile." if fixed
                                  else f"Track {rule}; replace or isolate {package} until a fix is published."),
                          package=package, installed=vuln.get("InstalledVersion"), fixed=fixed,
                          ecosystem=item.get("Type"), url=vuln.get("PrimaryURL"))
    for path in sorted(requirements):
        check.target(path, "lockfile", "skipped", "Trivy did not report assessed package versions for this file",
                     pins_verified=False)
    groups = {}
    for path in supported:
        groups.setdefault((inv.service_for(path, inventory), ecosystem(path)), []).append(path)
    check.scope["ecosystems"] = sorted({f"{s or '.'}:{e}" for s, e in groups})
    for (service, eco), paths in sorted(groups.items(), key=lambda kv: (str(kv[0][0]), kv[0][1])):
        if (service, eco) not in resolved:
            check.gap(f"{eco} dependencies of {service or 'the repository root'} ({', '.join(paths)}) could not "
                      "be resolved by Trivy; add a supported lockfile")
    return check
