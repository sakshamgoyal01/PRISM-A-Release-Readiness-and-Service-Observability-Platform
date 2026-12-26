"""Optional project configuration: `prism.toml` at the repository root.

The directory is the only required input. This file only adds facts PRISM
cannot discover safely: which built image artifacts correspond to which
Dockerfile, and which local test services the owner authorizes for passive
runtime observation. Invalid entries are reported as gaps, never executed.
"""
import tomllib
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlparse

FILE = "prism.toml"
MAX_BYTES = 262_144
LOCAL_HOSTS = ("localhost",)


@dataclass
class BuiltImage:
    dockerfile: str
    image: str
    archive: str | None


@dataclass
class RuntimeService:
    name: str
    service: str
    target: str


@dataclass
class ProjectConfig:
    present: bool = False
    built: list = field(default_factory=list)
    runtime: list = field(default_factory=list)
    exclude: list = field(default_factory=list)
    platform: str = "linux/amd64"
    problems: list = field(default_factory=list)


def _inside(root, relative):
    if not isinstance(relative, str) or not relative or relative.startswith("/") or "\\" in relative:
        return None
    candidate = (root / relative).resolve()
    if candidate != root and root not in candidate.parents:
        return None
    return candidate.relative_to(root).as_posix()


def is_local_target(target):
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.hostname in LOCAL_HOSTS:
        return True
    try:
        return ip_address(parsed.hostname).is_loopback
    except ValueError:
        return False


def load(root):
    root = Path(root)
    path = root / FILE
    config = ProjectConfig()
    if path.is_symlink() or not path.is_file():
        return config
    config.present = True
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ValueError(f"larger than {MAX_BYTES} bytes")
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, tomllib.TOMLDecodeError) as error:
        config.problems.append(f"{FILE} could not be read: {error}")
        return config
    images = data.get("images", {}) if isinstance(data.get("images", {}), dict) else {}
    platform = images.get("platform", config.platform)
    if isinstance(platform, str) and platform.count("/") in (1, 2):
        config.platform = platform
    for number, entry in enumerate(images.get("built", []) if isinstance(images.get("built"), list) else [], 1):
        where = f"{FILE} images.built entry {number}"
        if not isinstance(entry, dict) or not isinstance(entry.get("image"), str) or not entry["image"].strip():
            config.problems.append(f"{where} needs an image name")
            continue
        dockerfile = _inside(root, entry.get("dockerfile"))
        if dockerfile is None:
            config.problems.append(f"{where} needs a dockerfile path inside the repository")
            continue
        archive = None
        if entry.get("archive") is not None:
            archive = _inside(root, entry["archive"])
            if archive is None:
                config.problems.append(f"{where} archive must be a path inside the repository; ignored")
        config.built.append(BuiltImage(dockerfile, entry["image"].strip(), archive))
    runtime = data.get("runtime", {}) if isinstance(data.get("runtime", {}), dict) else {}
    names = set()
    for number, entry in enumerate(runtime.get("services", []) if isinstance(runtime.get("services"), list) else [], 1):
        where = f"{FILE} runtime.services entry {number}"
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) and entry[k].strip()
                                                  for k in ("name", "service", "target")):
            config.problems.append(f"{where} needs name, service and target")
            continue
        if entry["name"] in names:
            config.problems.append(f"{where} repeats the name {entry['name']!r}")
            continue
        service = _inside(root, entry["service"]) if entry["service"] != "." else "."
        if service is None:
            config.problems.append(f"{where} service must be a directory inside the repository")
            continue
        if not is_local_target(entry["target"]):
            config.problems.append(f"{where} target {entry['target']!r} is not a local http(s) address; PRISM only "
                                   "observes authorized local test services")
            continue
        names.add(entry["name"])
        config.runtime.append(RuntimeService(entry["name"], service, entry["target"].rstrip("/")))
    scan = data.get("scan", {}) if isinstance(data.get("scan", {}), dict) else {}
    for value in scan.get("exclude", []) if isinstance(scan.get("exclude"), list) else []:
        relative = _inside(root, value)
        if relative and relative != ".":
            config.exclude.append(relative)
        else:
            config.problems.append(f"{FILE} scan.exclude entry {value!r} is not a path inside the repository")
    return config
