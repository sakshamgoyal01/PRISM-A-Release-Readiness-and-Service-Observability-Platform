"""Opt-in local trials for simple, independent GitHub Actions Bash jobs."""
from hashlib import sha256
from pathlib import Path
import os
import shutil
import selectors
from time import monotonic
import subprocess
import tarfile
import tempfile
from uuid import uuid4

import yaml

from prism.blackbox.gha import Unsupported
from . import Check
from .references import fields, inspect_path, scalar

ID = "pipelines.trial"
VERSION = "1"
IMAGES = {"ubuntu-22.04": "ubuntu:22.04", "ubuntu-24.04": "ubuntu:24.04", "ubuntu-latest": "ubuntu:24.04"}


def _plan(node):
    job = fields(node, "job")
    image = IMAGES.get(scalar(job.get("runs-on")))
    if not image or set(job) - {"name", "runs-on", "steps", "permissions"}:
        raise ValueError("Use the CI provider to verify this runner, matrix, dependency or conditional job.")
    steps = job.get("steps")
    if not isinstance(steps, yaml.SequenceNode) or not 0 < len(steps.value) <= 100:
        raise ValueError("Expected 1 to 100 workflow steps.")
    plan = []
    identities = set()
    for number, entry in enumerate(steps.value, 1):
        step = fields(entry, "step")
        line = entry.start_mark.line + 1
        identity = scalar(step.get("id")) or scalar(step.get("name")) or scalar(step.get("run")) or scalar(step.get("uses"))
        identity = sha256(identity.encode()).hexdigest()
        if identity in identities:
            raise ValueError(f"Give step {number} a distinct name or id to verify it across trials.")
        identities.add(identity)
        if set(step) <= {"id", "name", "uses"} and scalar(step.get("uses")) in ("actions/checkout@v3", "actions/checkout@v4", "actions/checkout@v5") and number == 1:
            plan.append((line, identity, None))
            continue
        command = scalar(step.get("run"))
        if not command or "${{" in command or set(step) - {"id", "name", "shell", "run"} or (
                "shell" in step and scalar(step["shell"]) != "bash"):
            raise ValueError(f"Step {number}, line {line}, needs the provider runner. Local trials support Bash and initial checkout.")
        plan.append((line, identity, command))
    return image, plan


def _snapshot(root, inventory, archive):
    """Only inventoried regular files enter the disposable runner. No host mount is exposed."""
    total = 0
    if inventory.get("files_truncated") or inventory.get("unreadable") or inventory.get("links"):
        raise ValueError("Trial needs a readable snapshot with complete file inventory and no symbolic links.")
    with tarfile.open(archive, "w") as tar:
        for name in inventory["files"]:
            path = root / name
            if path.resolve() != path or not path.is_file():
                raise ValueError("The source changed while preparing the local trial.")
            info = tar.gettarinfo(str(path), arcname=name)
            if not info.isreg():
                raise ValueError("The snapshot contains an unsupported file.")
            total += info.size
            if total > 256 << 20:
                raise ValueError("Trial snapshot exceeds 256 MiB. Select a smaller project.")
            info.uid = info.gid = 65534
            info.uname = info.gname = ""
            info.mode = 0o755 if info.mode & 0o111 else 0o644
            with path.open("rb") as stream:
                tar.addfile(info, stream)


def _docker(command, *, stdin=None, timeout=30, output=None):
    if output is not None:
        # Keep only complete fixed status lines, never arbitrary checkout output.
        pending = bytearray()
        discarded = False
        deadline = monotonic()+timeout
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as proc, selectors.DefaultSelector() as reader:
            try:
                reader.register(proc.stdout,selectors.EVENT_READ)
                while True:
                    remaining = deadline-monotonic()
                    if remaining<=0 or not reader.select(remaining):
                        raise subprocess.TimeoutExpired(command,timeout)
                    chunk=os.read(proc.stdout.fileno(),8192)
                    if not chunk:
                        break
                    parts=chunk.split(b"\n")
                    for number,part in enumerate(parts):
                        if len(pending)+len(part)>16:
                            discarded=True
                        if not discarded:
                            pending.extend(part)
                        if number < len(parts)-1:
                            if not discarded and pending.rstrip(b"\r") in (b"PASS",b"FAIL",b"SKIP") and len(output)<8:
                                output.append(pending.decode("ascii").strip())
                            pending.clear()
                            discarded=False
                return proc.wait(timeout=max(0,deadline-monotonic()))
            finally:
                if proc.poll() is None:
                    proc.kill()

    return subprocess.run(command, stdin=stdin if stdin is not None else subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout).returncode


def _execute(docker, image, plan, archive, check, file, job):
    name = "prism-trial-" + uuid4().hex
    target = f"{file}#{job}"
    try:
        code = _docker([*docker, "run", "-d", "--name", name, "--pull=never", "--network=none",
                        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only",
                        "--user=65534:65534", "--pids-limit=64", "--memory=384m", "--cpus=1",
                        "--log-driver=none", "--tmpfs=/work:rw,exec,nosuid,nodev,size=256m,mode=1777",
                        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=32m", "--workdir=/work",
                        "--entrypoint=/bin/sleep", image, "600"])
        if code:
            raise ValueError(f"Start local Docker and provision {image} to run this job.")
        passed = []
        transcript = []
        for number, (line, identity, script) in enumerate(plan, 1):
            if script is None:
                with archive.open("rb") as stream:
                    if _docker([*docker, "exec", "-i", name, "tar", "-xf", "-"], stdin=stream):
                        raise ValueError("Could not load the scanned checkout into the trial.")
                transcript.append(f"Step {number} · line {line} · checkout completed")
                passed.append(identity)
                continue
            output = []
            code = _docker([*docker, "exec", name, "/bin/bash", "--noprofile", "--norc", "-eo", "pipefail",
                            "-c", script], timeout=60, output=output)
            transcript.append(f"Step {number} · line {line} · Bash exit {code}")
            transcript.extend("  Output: "+marker for marker in output)
            if code in (125, 126, 127, 137):
                raise ValueError(f"Step {number}, line {line}, exited {code}. Check the runner tools and resource limits.")
            if code:
                check.finding("local-step-failed", target, f"step={identity}", "high", f"Local CI trial failed at step {number}",
                              f"Job {job}, step {number} exited {code} in {image}. Later steps were skipped.",
                              file=file, line=line, job=job, trial_step=identity, runner_image=image, severity="HIGH",
                              remedy=f"Inspect the Bash command at {file}:{line}, reproduce exit {code}, correct the command or its inputs, and rerun the same job.")
                transcript.extend(f"Step {n} · skipped after failure" for n in range(number+1,len(plan)+1))
                check.target(target, "job", transcript=transcript, result="FAIL", step=number, exit_code=code, image=image, passed_steps=passed)
                return
            passed.append(identity)
        check.target(target, "job", transcript=transcript, result="PASS", steps=len(plan), image=image, passed_steps=passed)
    finally:
        _docker([*docker, "rm", "-f", name])


def run(root, inventory):
    check = Check(ID, "pipelines", "Local CI job trial", VERSION, "docker")
    definitions = inventory.get("ci", [])
    if not definitions:
        check.fail("failed", "No pipeline definition was found for the requested trial.")
        return check
    binary = shutil.which("docker")
    # Never send source to a remote Docker context.
    docker = None
    if binary and not os.environ.get("DOCKER_CONTEXT") and os.getenv("DOCKER_HOST", "").startswith("unix://"):
        docker = [binary, "--host", os.environ["DOCKER_HOST"]]
    elif binary and not os.environ.get("DOCKER_HOST"):
        endpoint = subprocess.run([binary, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
                                  capture_output=True, text=True, timeout=10)
        if endpoint.returncode == 0 and endpoint.stdout.strip().startswith("unix://"):
            docker = [binary, "--host", endpoint.stdout.strip()]
    check.scope = {"runner": "Local Ubuntu container, no network; inventoried checkout files only",
                   "supported": "Independent Bash jobs; initial actions/checkout supported"}
    with tempfile.TemporaryDirectory(prefix="prism-ci-") as tmp:
        archive = Path(tmp) / "source.tar"
        for definition in definitions:
            file = definition["path"]
            try:
                if definition["provider"] != "github-actions":
                    raise ValueError("Use the provider runner for this pipeline format.")
                doc = fields(yaml.compose(inspect_path(root, file, (), read=True)), "workflow")
                if set(doc) - {"name", "on", "jobs", "permissions", "run-name"}:
                    raise ValueError("Workflow-level settings require the provider runner.")
                jobs = fields(doc.get("jobs"), "jobs")
                if not jobs:
                    raise ValueError("Workflow contains no jobs.")
                for job, node in jobs.items():
                    try:
                        image, plan = _plan(node)
                        if not docker:
                            raise ValueError("Connect a local Docker engine to run the trial.")
                        if any(cmd is None for _, _, cmd in plan) and not archive.exists():
                            try:
                                _snapshot(root, inventory, archive)
                            except Exception:
                                archive.unlink(missing_ok=True)
                                raise
                        _execute(docker, image, plan, archive, check, file, job)
                    except (ValueError, Unsupported, OSError, subprocess.TimeoutExpired) as exc:
                        reason = "Local trial timed out." if isinstance(exc, subprocess.TimeoutExpired) else str(exc)
                        check.target(f"{file}#{job}", "job", "partial", reason, result="UNVERIFIED")
            except (ValueError, Unsupported, OSError, yaml.YAMLError, RecursionError):
                check.target(file, "workflow", "partial", "Unsupported or unreadable workflow. Inspect its CI definition and use its provider runner.", result="UNVERIFIED")
    return check
