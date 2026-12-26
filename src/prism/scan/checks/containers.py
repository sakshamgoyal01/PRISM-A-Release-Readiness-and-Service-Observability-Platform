"""Container checks with Trivy: Dockerfile and deployment configuration, and image artifacts.

Images are classified by how the repository uses them:

- base: named in a Dockerfile FROM line
- deployment: run directly by Compose or a Kubernetes manifest
- built: the image produced from one of the repository's Dockerfiles

Finding a Dockerfile does not prove its final image was scanned. A built image
is scanned only from an archive named in prism.toml or from a local container
engine; otherwise it is a coverage gap. In a built image, vulnerabilities in
layers shared with its scanned base image are reported once, under the base.
"""
import tempfile
from pathlib import Path

from prism.scan import inventory as inv
from prism.scan import tools
from prism.scan.checks import Check, priority, text_anchor
from prism.scan.checks import trivy

CONFIG_VERSION = "1"
IMAGES_VERSION = "2"
MAX_IMAGES = 60
IMAGE_TIMEOUT = 900
CREDENTIAL_ERRORS = ("docker-credential", "error getting credentials", "credential helper")


def run_config(root, inventory):
    check = Check("containers.config", "containers", "Dockerfile and deployment configuration", CONFIG_VERSION,
                  "trivy")
    files = inventory["dockerfiles"] + inventory["deployment_manifests"]
    check.scope = dict(dockerfiles=inventory["dockerfiles"], deployment_manifests=inventory["deployment_manifests"],
                       compose=inventory["compose"])
    if inventory["compose"]:
        check.notes.append("Compose files are inventoried for images and services; Trivy has no Compose "
                           "configuration checks, so their settings were not evaluated.")
    if not files:
        check.fail("not-applicable", "no Dockerfiles or deployment manifests were found")
        return check
    located = tools.locate("trivy")
    check.tool_version = located.version
    if not located.usable:
        check.fail("missing-tool", located.problem)
        return check
    arguments = ["config", "--skip-check-update", "--file-patterns", r"dockerfile:(^|/)(Dockerfile|Containerfile)[^/]*$",
                 "--file-patterns", r"dockerfile:[^/]*\.[Dd]ockerfile$"]
    for entry in inventory["excluded"]:
        arguments += ["--skip-dirs", str(root / entry["path"])]
    with tempfile.TemporaryDirectory(prefix="prism-trivy-") as tmp:
        data, result = trivy.run_json(located, [*arguments, str(root)], Path(tmp))
    check.exit_codes.append(result.exit_code)
    if data is None:
        check.fail("failed", f"trivy exited {result.exit_code}: {tools.first_error_line(result.stderr)}"
                   if not result.timed_out else f"trivy did not finish within {trivy.TIMEOUT} seconds")
        return check
    examined = set()
    for item in data.get("Results") or []:
        target = trivy.relative(item.get("Target", ""), root)
        examined.add(target)
        seen = {}
        for misconfig in item.get("Misconfigurations") or []:
            if misconfig.get("Status", "FAIL") != "FAIL":
                continue
            rule = misconfig.get("ID") or misconfig.get("AVDID") or "unknown"
            cause = misconfig.get("CauseMetadata") or {}
            code = " ".join(l.get("Content", "") for l in (cause.get("Code") or {}).get("Lines") or [])
            anchor = text_anchor(f"{misconfig.get('Message')}|{code}", seen.setdefault(rule, {}))
            line = cause.get("StartLine") or None
            check.finding(rule, target, anchor, priority(misconfig.get("Severity")), misconfig.get("Title") or rule,
                          f"{misconfig.get('Message') or misconfig.get('Title')} ({item.get('Type')} check {rule}, "
                          f"{misconfig.get('Severity')})", file=target, line=line,
                          service=inv.service_for(target, inventory), severity=misconfig.get("Severity"),
                          remedy=misconfig.get("Resolution"), config_type=item.get("Type"),
                          url=misconfig.get("PrimaryURL"))
    for path in files:
        check.target(path, "file", "complete" if path in examined else "partial",
                     None if path in examined else "Trivy did not recognize this file as a configuration it checks")
    return check


def _scan_image(located, entry, root, workdir, platform, engine, engine_env):
    """Return (data or None, how the image was read, problem)."""
    base = ["image", "--scanners", "vuln", "--skip-db-update", "--skip-java-db-update", "--offline-scan",
            "--list-all-pkgs"]
    if "built" in entry["kinds"]:
        if entry.get("archive"):
            archive = root / entry["archive"]
            if not archive.is_file() or archive.is_symlink():
                return None, None, (f"built image {entry['ref']} is not available: archive {entry['archive']} "
                                    "was not found")
            data, result = trivy.run_json(located, [*base, "--input", str(archive)], workdir, IMAGE_TIMEOUT)
            return data, f"archive {entry['archive']}", None if data else tools.first_error_line(result.stderr)
        if not engine:
            return None, None, (f"built image {entry['ref']} is not available: no archive is configured in "
                                "prism.toml and no local container engine was found")
        data, result = trivy.run_json(located, [*base, "--image-src", engine, entry["ref"]], workdir, IMAGE_TIMEOUT,
                                      engine_env)
        if data is None:
            return None, None, (f"built image {entry['ref']} was not found in the local {engine} engine: "
                                f"{tools.first_error_line(result.stderr)}")
        return data, f"local {engine} engine", None
    sources = ",".join(([engine] if engine else []) + ["remote"])
    arguments = [*base, "--image-src", sources, "--platform", platform, entry["ref"]]
    data, result = trivy.run_json(located, arguments, workdir, IMAGE_TIMEOUT, engine_env)
    if data is None and any(marker in result.stderr for marker in CREDENTIAL_ERRORS):
        empty = workdir / "docker-config"
        empty.mkdir(exist_ok=True)
        data, result = trivy.run_json(located, arguments, workdir, IMAGE_TIMEOUT,
                                      dict(engine_env, DOCKER_CONFIG=str(empty)))
    if data is None:
        if result.timed_out:
            return None, None, f"image {entry['ref']} could not be scanned within {IMAGE_TIMEOUT} seconds"
        return None, None, (f"image {entry['ref']} is not accessible (private, missing or offline registry): "
                            f"{tools.first_error_line(result.stderr)}")
    return data, "registry" if not engine else f"{engine} engine or registry", None


def _digest(data, entry):
    """Return (digest, kind): the registry digest scanned, or the image ID of a local or archived image."""
    metadata = data.get("Metadata") or {}
    for repo_digest in metadata.get("RepoDigests") or []:
        if "@" in repo_digest:
            return repo_digest.split("@", 1)[1], "repository-digest"
    if "@" in entry["ref"]:
        return entry["ref"].split("@", 1)[1], "repository-digest"
    return metadata.get("ImageID"), "image-id"


def run_images(root, inventory, platform):
    check = Check("containers.images", "containers", "Container image vulnerabilities", IMAGES_VERSION, "trivy")
    images = inventory["images"]
    check.scope = dict(images=[i["ref"] for i in images], platform=platform)
    if not images:
        check.fail("not-applicable", "no image references or built images were found")
        return check
    located = tools.locate("trivy")
    check.tool_version = located.version
    if not located.usable:
        check.fail("missing-tool", located.problem)
        return check
    engine, engine_path = tools.engine()
    engine_env = tools.engine_env(engine, engine_path) if engine else {}
    check.scope["container_engine"] = engine
    order = sorted(images, key=lambda i: ("built" in i["kinds"], i["ref"]))
    if len(order) > MAX_IMAGES:
        check.gap(f"{len(order)} images referenced; only the first {MAX_IMAGES} were scanned")
        order = order[:MAX_IMAGES]
    base_layers = {}
    with tempfile.TemporaryDirectory(prefix="prism-trivy-") as tmp:
        workdir = Path(tmp)
        advisory, problem, stale = trivy.advisory_status(located, workdir)
        check.scope["advisories"] = advisory
        if problem:
            check.fail("failed", problem)
            return check
        if stale:
            check.gap(stale)
        for entry in order:
            kind = next(k for k in ("built", "deployment", "base") if k in entry["kinds"])
            data, how, problem = _scan_image(located, entry, root, workdir, platform, engine, engine_env)
            if data is None:
                check.target(entry["ref"], f"{kind}-image", "failed", problem, kinds=entry["kinds"],
                             consumers=entry["consumers"], digest=None)
                continue
            metadata = data.get("Metadata") or {}
            digest, digest_kind = _digest(data, entry)
            diff_ids = metadata.get("DiffIDs") or []
            if "base" in entry["kinds"]:
                for source in entry["sources"]:
                    base_layers.setdefault(source.rsplit(":", 1)[0], set()).update(diff_ids)
            inherited = base_layers.get(entry.get("dockerfile"), set()) if kind == "built" else set()
            image_config = metadata.get("ImageConfig") or {}
            built_for = "/".join(p for p in (image_config.get("os"), image_config.get("architecture")) if p)
            if kind == "built" and built_for.count("/") == 1 and not platform.startswith(built_for):
                check.notes.append(
                    f"{entry['ref']} is built for {built_for}, but base images were scanned for {platform}. Their "
                    "layers cannot be matched, so base-image vulnerabilities are also listed under this image. "
                    f"Set platform = \"{built_for}\" under [images] in prism.toml.")
            os_info = metadata.get("OS") or {}
            target = check.target(entry["ref"], f"{kind}-image", kinds=entry["kinds"], consumers=entry["consumers"],
                                  digest=digest, digest_kind=digest_kind, image_id=metadata.get("ImageID"),
                                  read_from=how,
                                  os=f"{os_info.get('Family')} {os_info.get('Name')}" if os_info else None)
            if os_info.get("EOSL"):
                check.notes.append(f"{entry['ref']} runs {os_info.get('Family')} {os_info.get('Name')}, which no "
                                   "longer receives security updates.")
            first = entry["sources"][0] if entry["sources"] else None
            file, line = (first.rsplit(":", 1)[0], int(first.rsplit(":", 1)[1])) if first and ":" in first else (
                first or entry.get("dockerfile"), None)
            skipped = 0
            for result in data.get("Results") or []:
                for vuln in result.get("Vulnerabilities") or []:
                    layer = (vuln.get("Layer") or {}).get("DiffID")
                    if layer and layer in inherited:
                        skipped += 1
                        continue
                    origin = "application" if kind == "built" else ("base" if kind == "base" else "image")
                    package = vuln.get("PkgName", "?")
                    rule = vuln.get("VulnerabilityID", "unknown")
                    fixed = vuln.get("FixedVersion") or None
                    check.finding(
                        rule, entry["ref"], f"pkg={package.lower()};path={vuln.get('PkgPath') or ''}",
                        priority(vuln.get("Severity")), vuln.get("Title") or rule,
                        f"{package} {vuln.get('InstalledVersion')} in {kind} image {entry['ref']} (digest {digest}) "
                        f"is affected by {rule} ({vuln.get('Severity')}). Used by: {', '.join(entry['consumers'])}.",
                        file=file, line=line, service=entry["consumers"][0] if entry["consumers"] else None,
                        severity=vuln.get("Severity"),
                        remedy=(f"Rebuild on a base image that ships {package} {fixed} or later." if fixed and
                                result.get("Class") == "os-pkgs" else
                                f"Upgrade {package} to {fixed} or later." if fixed else
                                f"No fixed version of {package} is published; consider another base image."),
                        image=entry["ref"], image_kind=kind, digest=digest, layer=origin, package=package,
                        package_target=(result.get("Type") if result.get("Class") == "os-pkgs" else result.get("Target")),
                        package_layer=layer,
                        installed=vuln.get("InstalledVersion"), fixed=fixed, consumers=entry["consumers"],
                        package_class=result.get("Class"), url=vuln.get("PrimaryURL"))
            if skipped:
                target["inherited_from_base"] = skipped
                check.notes.append(f"{entry['ref']}: {skipped} vulnerabilities are in layers shared with its scanned "
                                   "base image and are reported under the base image.")
    for gap in inventory["image_gaps"]:
        check.gap(gap)
    return check
