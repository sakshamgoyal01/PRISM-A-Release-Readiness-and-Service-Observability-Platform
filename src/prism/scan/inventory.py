"""Repository discovery: services, languages, manifests, container and CI files.

Walks the whole tree without following symbolic links, records what it
excluded or could not read, groups files into services (the nearest directory
holding a dependency manifest or Dockerfile), and resolves image references
from Dockerfile stages, Compose services and Kubernetes manifests.
"""
import fnmatch
import hashlib
import os
import re
import stat
from pathlib import Path

import yaml

EXCLUDED_DIRS = {
    ".git": "version control metadata", ".hg": "version control metadata", ".svn": "version control metadata",
    "node_modules": "installed dependencies", "bower_components": "installed dependencies",
    ".venv": "virtual environment", "venv": "virtual environment", "__pycache__": "bytecode cache",
    ".mypy_cache": "tool cache", ".pytest_cache": "tool cache", ".ruff_cache": "tool cache", ".tox": "tool cache",
    ".nox": "tool cache", ".terraform": "tool cache", ".gradle": "tool cache", ".idea": "editor settings",
    ".prism": "PRISM artifacts",
}
MAX_FILES = 200_000
MAX_LISTED_PATHS = 50_000
MAX_PARSE_BYTES = 1_048_576
HASH_LIMIT = 1_048_576

LANGUAGES = {
    ".py": "python", ".pyw": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".go": "go", ".java": "java",
    ".kt": "kotlin", ".kts": "kotlin", ".rb": "ruby", ".php": "php", ".cs": "csharp", ".rs": "rust", ".c": "c",
    ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp", ".swift": "swift", ".scala": "scala", ".sh": "shell",
    ".bash": "shell", ".tf": "terraform", ".ex": "elixir", ".exs": "elixir", ".dart": "dart",
}
MANIFESTS = ("requirements*.txt", "Pipfile", "Pipfile.lock", "poetry.lock", "pyproject.toml", "setup.py", "uv.lock",
             "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "go.mod",
             "go.sum", "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "Gemfile", "Gemfile.lock",
             "composer.json", "composer.lock", "Cargo.toml", "Cargo.lock", "*.csproj", "packages.lock.json",
             "mix.lock", "pubspec.lock", "Package.resolved", "conan.lock", "deno.json", "deno.jsonc", "deno.lock")
DOCKERFILES = ("Dockerfile", "Dockerfile.*", "*.Dockerfile", "*.dockerfile", "Containerfile", "Containerfile.*")
COMPOSE = ("docker-compose.yml", "docker-compose.yaml", "docker-compose.*.yml", "docker-compose.*.yaml",
           "compose.yml", "compose.yaml", "compose.*.yml", "compose.*.yaml")
CI_FILES = (
    ("github-actions", re.compile(r"^(.*/)?\.github/workflows/[^/]+\.ya?ml$")),
    ("gitlab-ci", re.compile(r"^(.*/)?\.gitlab-ci\.ya?ml$")),
    ("azure-pipelines", re.compile(r"^(.*/)?(azure-pipelines[^/]*\.ya?ml|\.azure-pipelines/[^/]+\.ya?ml)$")),
    ("bitbucket-pipelines", re.compile(r"^(.*/)?bitbucket-pipelines\.ya?ml$")),
    ("jenkins", re.compile(r"^(.*/)?Jenkinsfile[^/]*$")),
    ("circleci", re.compile(r"^(.*/)?\.circleci/config\.ya?ml$")),
)
CONTAINER_KEYS = ("containers", "initContainers", "ephemeralContainers")


def _match(name, patterns):
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def _read(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
        data = os.read(fd, MAX_PARSE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_PARSE_BYTES:
        raise ValueError(f"larger than {MAX_PARSE_BYTES} bytes")
    return data.decode("utf-8-sig")


def _digest(path, size, full=False):
    if size > HASH_LIMIT and not full:
        return f"size={size}"
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


class TreeProof:
    """Digest of paths, Git executable bits and complete content digests in walk order."""
    def __init__(self):
        self.hash = hashlib.sha256()
        self.regular = True

    def add(self, path, content_hash, executable):
        mode = "100755" if executable else "100644"
        self.hash.update(f"{mode} {path}\0{content_hash}\n".encode())

    def digest(self):
        return self.hash.hexdigest() if self.regular else None


def walk(root, extra_excludes=(), full=False, proof=None, archive_executables=None):
    """Return files (relative POSIX paths), exclusions, unreadable paths and a content snapshot digest."""
    files, excluded, unreadable, links = [], [], [], []
    snapshot = hashlib.sha256()
    truncated = False
    extra = set(extra_excludes)

    def onerror(error):
        unreadable.append(dict(path=Path(error.filename).relative_to(root).as_posix() if error.filename else "?",
                               reason=error.strerror or str(error)))

    for directory, dirnames, filenames in os.walk(root, onerror=onerror, followlinks=False):
        base = Path(directory)
        relative_dir = base.relative_to(root).as_posix()
        kept = []
        for name in sorted(dirnames):
            relative = name if relative_dir == "." else f"{relative_dir}/{name}"
            if (base / name).is_symlink():
                links.append(relative)
            elif name in EXCLUDED_DIRS:
                excluded.append(dict(path=relative, reason=EXCLUDED_DIRS[name]))
            elif relative in extra:
                excluded.append(dict(path=relative, reason="excluded by prism.toml"))
            else:
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            relative = name if relative_dir == "." else f"{relative_dir}/{name}"
            path = base / name
            if relative in extra:
                excluded.append(dict(path=relative, reason="excluded by prism.toml"))
                continue
            try:
                info = path.lstat()
            except OSError as error:
                unreadable.append(dict(path=relative, reason=error.strerror))
                continue
            if stat.S_ISLNK(info.st_mode):
                links.append(relative)
                continue
            if not stat.S_ISREG(info.st_mode):
                if proof is not None:
                    proof.regular = False
                continue
            if len(files) >= MAX_FILES:
                truncated = True
                continue
            try:
                content_hash = _digest(path, info.st_size, full)
                snapshot.update(f"{relative}\0{content_hash}\n".encode())
                if proof is not None:
                    executable = relative in archive_executables if archive_executables is not None else info.st_mode & stat.S_IXUSR
                    proof.add(relative, content_hash, executable)
            except OSError as error:
                unreadable.append(dict(path=relative, reason=error.strerror))
                continue
            files.append(relative)
    return files, excluded, unreadable, links, truncated, snapshot.hexdigest()


def _service_of(path, service_dirs):
    parts = path.split("/")[:-1]
    while parts:
        candidate = "/".join(parts)
        if candidate in service_dirs:
            return candidate
        parts.pop()
    return "." if "." in service_dirs else None


def service_for(path, inventory):
    return _service_of(path, set(inventory["services"]))


# Dockerfile parsing -------------------------------------------------------------------------------------------

_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-+][^}]*)?\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _logical_lines(text):
    """Join backslash continuations; yield (first line number, instruction text)."""
    buffer, start = [], None
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if buffer and stripped.startswith("#"):
            continue
        if start is None:
            start = number
        if stripped.endswith("\\"):
            buffer.append(stripped[:-1])
            continue
        buffer.append(stripped)
        yield start, " ".join(buffer)
        buffer, start = [], None
    if buffer:
        yield start, " ".join(buffer)


def _substitute(value, args):
    missing = []

    def replace(match):
        name = match.group(1) or match.group(2)
        if args.get(name):
            return args[name]
        missing.append(name)
        return match.group(0)

    return _VAR.sub(replace, value), missing


def parse_dockerfile(text):
    """Return stages: dict(line, image, alias, kind, unresolved, exposes) where kind is image, stage or scratch."""
    global_args, stage_args, stages, aliases, exposes = {}, None, [], set(), False
    for line, instruction in _logical_lines(text):
        keyword, _, rest = instruction.partition(" ")
        keyword = keyword.upper()
        rest = rest.strip()
        if keyword == "ARG":
            for item in rest.split():
                name, sep, default = item.partition("=")
                target = global_args if stage_args is None else stage_args
                target[name] = default.strip("\"'") if sep else target.get(name, global_args.get(name, ""))
        elif keyword == "FROM":
            tokens = [t for t in rest.split() if not t.startswith("--")]
            if not tokens:
                continue
            reference = tokens[0]
            alias = tokens[2] if len(tokens) >= 3 and tokens[1].upper() == "AS" else None
            resolved, missing = _substitute(reference, global_args)
            if resolved.lower() in aliases:
                kind = "stage"
            elif resolved == "scratch":
                kind = "scratch"
            else:
                kind = "image"
            stages.append(dict(line=line, image=resolved, alias=alias, kind=kind, unresolved=sorted(set(missing))))
            if alias:
                aliases.add(alias.lower())
            stage_args = {}
        elif keyword == "EXPOSE":
            exposes = True
    return stages, exposes


# YAML helpers ---------------------------------------------------------------------------------------------------

def _image_lines(text, value):
    pattern = re.compile(r"^\s*-?\s*image\s*:\s*[\"']?" + re.escape(value) + r"[\"']?\s*(#.*)?$")
    return [n for n, line in enumerate(text.splitlines(), 1) if pattern.match(line)]


def _documents(text):
    try:
        return [d for d in yaml.safe_load_all(text) if d is not None], None
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        return [], f"not valid YAML" + (f" at line {mark.line + 1}" if mark else "")


def _k8s_images(document):
    found = []

    def visit(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in CONTAINER_KEYS and isinstance(value, list):
                    for container in value:
                        if isinstance(container, dict) and isinstance(container.get("image"), str):
                            found.append(container["image"])
                else:
                    visit(value)
        elif isinstance(node, list):
            for item in node:
                visit(item)

    visit(document)
    return found


# Discovery ------------------------------------------------------------------------------------------------------

def discover(root, config, full=False, proof=None, archive_executables=None):
    root = Path(root)
    files, excluded, unreadable, links, truncated, snapshot = walk(root, config.exclude, full, proof, archive_executables)
    gaps = list(config.problems)
    if truncated:
        gaps.append(f"more than {MAX_FILES} files; later files were not inventoried")
    image_gaps = []
    for entry in unreadable:
        gaps.append(f"{entry['path']} could not be read: {entry['reason']}")

    names = {path: path.rsplit("/", 1)[-1] for path in files}
    manifests = [p for p in files if _match(names[p], MANIFESTS)]
    dockerfiles = [p for p in files if _match(names[p], DOCKERFILES)]
    compose = [p for p in files if _match(names[p], COMPOSE)]
    ci = []
    for path in files:
        for provider, pattern in CI_FILES:
            if pattern.match(path):
                ci.append(dict(provider=provider, path=path))
                break
    ci_paths = {c["path"] for c in ci}

    service_dirs = {p.rsplit("/", 1)[0] if "/" in p else "." for p in manifests + dockerfiles}
    services = {d: dict(path=d, languages={}, manifests=[], dockerfiles=[], exposes=False) for d in sorted(service_dirs)}
    languages = {}
    for path in files:
        language = LANGUAGES.get(os.path.splitext(path)[1].lower())
        if not language:
            continue
        languages[language] = languages.get(language, 0) + 1
        owner = _service_of(path, service_dirs)
        if owner:
            services[owner]["languages"][language] = services[owner]["languages"].get(language, 0) + 1
    for path in manifests:
        services[_service_of(path, service_dirs)]["manifests"].append(path)
    for path in dockerfiles:
        services[_service_of(path, service_dirs)]["dockerfiles"].append(path)

    images = {}

    def image(ref, kind, source, consumer):
        entry = images.setdefault(ref, dict(ref=ref, kinds=[], sources=[], consumers=[], dockerfile=None,
                                            archive=None, unresolved=[]))
        if kind not in entry["kinds"]:
            entry["kinds"].append(kind)
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        if consumer and consumer not in entry["consumers"]:
            entry["consumers"].append(consumer)
        return entry

    dockerfile_info = {}
    for path in dockerfiles:
        owner = _service_of(path, service_dirs)
        try:
            stages, exposes = parse_dockerfile(_read(root / path))
        except (OSError, UnicodeDecodeError, ValueError) as error:
            gaps.append(f"{path} could not be parsed: {getattr(error, 'strerror', None) or error}")
            dockerfile_info[path] = dict(stages=[], error=True)
            continue
        dockerfile_info[path] = dict(stages=stages, error=False)
        services[owner]["exposes"] = services[owner]["exposes"] or exposes
        for stage in stages:
            if stage["kind"] != "image":
                continue
            if stage["unresolved"]:
                image_gaps.append(f"{path}:{stage['line']} FROM {stage['image']} depends on build argument(s) "
                            f"{', '.join(stage['unresolved'])} with no default; the base image is unknown")
                continue
            image(stage["image"], "base", f"{path}:{stage['line']}", owner)

    built = {}
    for entry in config.built:
        if entry.dockerfile not in dockerfile_info:
            image_gaps.append(f"prism.toml names {entry.dockerfile} for image {entry.image}, but that Dockerfile was not found")
            continue
        built[entry.dockerfile] = built.get(entry.dockerfile, []) + [entry]

    compose_built = {}
    for path in compose:
        try:
            text = _read(root / path)
        except (OSError, UnicodeDecodeError, ValueError) as error:
            gaps.append(f"{path} could not be read: {getattr(error, 'strerror', None) or error}")
            continue
        documents, problem = _documents(text)
        if problem:
            gaps.append(f"{path} is {problem}")
            continue
        base_dir = path.rsplit("/", 1)[0] if "/" in path else ""
        services_map = documents[0].get("services", {}) if documents and isinstance(documents[0], dict) else {}
        seen_lines = {}
        for name, spec in (services_map or {}).items():
            if not isinstance(spec, dict):
                continue
            consumer = f"compose:{name}"
            ref = spec.get("image") if isinstance(spec.get("image"), str) else None
            build = spec.get("build")
            if ref:
                lines = _image_lines(text, ref)
                index = seen_lines.get(ref, 0)
                seen_lines[ref] = index + 1
                line = lines[index] if index < len(lines) else (lines[0] if lines else None)
                entry = image(ref, "deployment", f"{path}:{line}" if line else path, consumer)
                if spec.get("ports"):
                    entry["exposed"] = True
            if build is not None:
                context = build if isinstance(build, str) else (build.get("context", ".") if isinstance(build, dict) else ".")
                dockerfile = build.get("dockerfile", "Dockerfile") if isinstance(build, dict) else "Dockerfile"
                joined = os.path.normpath(os.path.join(base_dir, context, dockerfile)).replace("\\", "/")
                if joined.startswith("../"):
                    image_gaps.append(f"{path} service {name} builds from outside the repository ({joined})")
                    continue
                if joined not in dockerfile_info:
                    image_gaps.append(f"{path} service {name} builds {joined}, which was not found")
                    continue
                if ref:
                    compose_built.setdefault(joined, []).append((ref, consumer))
                else:
                    compose_built.setdefault(joined, []).append((None, consumer))
                if spec.get("ports"):
                    services[_service_of(joined, service_dirs)]["exposes"] = True

    deployment_manifests = []
    for path in files:
        if not path.endswith((".yml", ".yaml")) or path in ci_paths or path in compose:
            continue
        try:
            text = _read(root / path)
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        if "apiVersion" not in text or "kind" not in text:
            continue
        documents, problem = _documents(text)
        if problem:
            if "{{" in text:
                gaps.append(f"{path} looks like a templated deployment manifest and was not rendered")
            continue
        kube = [d for d in documents if isinstance(d, dict) and "apiVersion" in d and "kind" in d]
        if not kube:
            continue
        deployment_manifests.append(path)
        seen_lines = {}
        for document in kube:
            workload = (document.get("metadata") or {}).get("name") or document.get("kind")
            for ref in _k8s_images(document):
                lines = _image_lines(text, ref)
                index = seen_lines.get(ref, 0)
                seen_lines[ref] = index + 1
                line = lines[index] if index < len(lines) else (lines[0] if lines else None)
                image(ref, "deployment", f"{path}:{line}" if line else path, f"k8s:{path}#{workload}")

    for path, info in sorted(dockerfile_info.items()):
        owner = _service_of(path, service_dirs)
        refs = [(e.image, None, e.archive) for e in built.get(path, [])]
        refs += [(ref, consumer, None) for ref, consumer in compose_built.get(path, []) if ref]
        unnamed = [consumer for ref, consumer in compose_built.get(path, []) if ref is None]
        if not refs:
            reason = (f"{', '.join(unnamed)} build(s) {path} without an image name" if unnamed
                      else f"no built image is identified for {path}")
            image_gaps.append(f"{reason}; the final image was not scanned (add an images.built entry to prism.toml)")
            continue
        for ref, consumer, archive in refs:
            entry = image(ref, "built", None, consumer)
            if owner not in entry["consumers"]:
                entry["consumers"].append(owner)
            entry["dockerfile"] = path
            if archive:
                entry["archive"] = archive
            for consumer in unnamed:
                if consumer not in entry["consumers"]:
                    entry["consumers"].append(consumer)

    for entry in images.values():
        entry["kinds"].sort(key=("built", "deployment", "base").index)
        entry["consumers"].sort()

    service_list = []
    for directory, service in services.items():
        service["languages"] = sorted(service["languages"])
        service["manifests"].sort()
        service["dockerfiles"].sort()
        service_list.append(service)
    listed = files[:MAX_LISTED_PATHS]
    return dict(
        file_count=len(files), files=listed, files_truncated=len(files) > len(listed) or truncated,
        languages=dict(sorted(languages.items())), services={s["path"]: s for s in service_list},
        manifests=sorted(manifests), dockerfiles=sorted(dockerfiles), compose=sorted(compose),
        deployment_manifests=sorted(deployment_manifests), ci=sorted(ci, key=lambda c: c["path"]),
        images=[images[k] for k in sorted(images)], excluded=excluded, unreadable=unreadable, links=links,
        config=dict(present=config.present, built=len(config.built), runtime=[r.name for r in config.runtime],
                    problems=list(config.problems)),
        gaps=gaps, image_gaps=image_gaps,
        notes=[f"{path} is a symbolic link and was not followed" for path in links]), snapshot
