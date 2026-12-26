"""Local prerequisites only. Target-level coverage comes from the completed scan."""
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from prism.scan import tools
from prism.scan.checks import trivy
from prism.storage import runs

BINARIES = {"code.sast":"semgrep", "code.secrets":"gitleaks", "code.dependencies":"trivy",
            "containers.config":"trivy", "containers.images":"trivy", "pipelines.taudit":"taudit"}


def advisories():
    cache = Path(os.getenv(trivy.CACHE_ENV) or runs.home() / "cache/trivy").expanduser() / "db"
    try:
        if not (cache / "trivy.db").stat().st_size:
            raise ValueError
        updated = datetime.fromisoformat(json.loads((cache / "metadata.json").read_bytes())["UpdatedAt"].replace("Z","+00:00"))
        days = (datetime.now(timezone.utc)-updated).total_seconds()/86400
        if days > float(os.getenv(trivy.MAX_AGE_ENV) or trivy.DEFAULT_MAX_AGE_DAYS):
            return "Advisory database stale. Run prism tools --update."
    except (TypeError, ValueError, OSError, KeyError):
        return "Advisory database missing or unreadable. Run prism tools --update."
    return "Advisory cache present."


def docker_images():
    binary=shutil.which("docker")
    if not binary:
        return None,"Docker unavailable."
    host=os.environ.get("DOCKER_HOST") or tools.engine_env("docker",binary).get("DOCKER_HOST","")
    if not host.startswith("unix://") or (os.getenv("DOCKER_CONTEXT") and os.getenv("DOCKER_HOST")):
        return None,"Local Docker endpoint unavailable."
    try:
        cmd=[binary,"--host",host]
        res=subprocess.run(cmd+["image","ls","--format","{{.Repository}}:{{.Tag}}"],capture_output=True,text=True,timeout=3)
        if res.returncode==0:
            images=set(res.stdout.splitlines())
            return images,f"Local Docker reachable ({len(images)} image tags)."
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None,"Local Docker engine unavailable."


def inspect(checks):
    names={BINARIES[c] for c in checks if c in BINARIES}
    statuses={n:(f"{n} executable found." if tools.which(n) else f"{n} missing. See prism tools.") for n in names}
    db=advisories() if set(checks)&{"code.dependencies","containers.images"} else ""
    result={}
    for check in checks:
        label=statuses.get(BINARIES.get(check),"Built-in check available.")
        if check in ("code.dependencies","containers.images"):
            label+=" "+db
        if check=="containers.images":
            label+=" Image availability is checked per discovered reference."
        if check=="runtime.passive":
            label+=" Requires an authorized local target in project configuration."
        if check=="pipelines.trial":
            label="Docker CLI present. Verify the local engine and Ubuntu images." if shutil.which("docker") else "Docker unavailable."
        result[check]=label
    return result


def verify(checks):
    """Check executable versions on explicit request, using the scanner's own tool path."""
    result=inspect(checks)
    versions={name:tools.locate(name) for name in {BINARIES[c] for c in checks if c in BINARIES}}
    for check in checks:
        if check in BINARIES:
            tool=versions[BINARIES[check]]
            status=f"{tool.name} {tool.version} ready." if tool.usable else tool.problem
            result[check]=status+" "+result[check].partition(". ")[2]
    if set(checks)&{"pipelines.trial","containers.images"}:
        images,engine=docker_images()
        if "containers.images" in checks:
            result["containers.images"]+=" "+engine
        if "pipelines.trial" in checks:
            runners=(images or set()) & {"ubuntu:22.04","ubuntu:24.04"}
            result["pipelines.trial"]=engine
            if images is not None:
                result["pipelines.trial"]+=" Runner images: "+(", ".join(sorted(runners)) or "missing")+"."

    return result
