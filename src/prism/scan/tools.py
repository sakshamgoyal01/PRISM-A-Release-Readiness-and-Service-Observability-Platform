"""External scanner discovery and bounded execution.

Scanners run without a shell, from a private temporary directory with a private
HOME, a timeout, bounded output and an environment that carries no provider
keys or tokens. A tool that is absent or too old is reported, never guessed.
"""
import os
import re
import selectors
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from prism.storage import runs

TOOLS_PATH_ENV = "PRISM_TOOLS_PATH"
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
# Semgrep loads CA trust anchors at start-up, even for --version and with metrics off, and aborts
# ("ca-certs: empty trust anchors") where the macOS keychain is unreadable, such as in sandboxes.
SYSTEM_CA_BUNDLE = "/etc/ssl/cert.pem"
_PASSTHROUGH = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy",
                "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "DOCKER_HOST", "CONTAINER_HOST")


@dataclass(frozen=True)
class Tool:
    name: str
    version_args: tuple
    version_pattern: str
    minimum: str
    install: str
    license: str


TOOLS = {
    "semgrep": Tool("semgrep", ("--version",), r"(\d+\.\d+\.\d+)", "1.50.0",
                    "python3 -m pip install semgrep  (or: pipx install semgrep; brew install semgrep)",
                    "LGPL-2.1-or-later (Semgrep Community Edition engine)"),
    "gitleaks": Tool("gitleaks", ("version",), r"(\d+\.\d+\.\d+)", "8.25.0",
                     "brew install gitleaks, or a checksummed release from https://github.com/gitleaks/gitleaks/releases",
                     "MIT"),
    "trivy": Tool("trivy", ("--version",), r"Version:\s*(\d+\.\d+\.\d+)", "0.56.0",
                  "brew install trivy, or a checksummed release from https://github.com/aquasecurity/trivy/releases",
                  "Apache-2.0"),
    "taudit": Tool("taudit", ("--version",), r"taudit\s+(\d+\.\d+\.\d+)", "1.3.1",
                   "cargo install taudit, or a checksummed release from https://github.com/0ryant/taudit/releases",
                   "AGPL-3.0-or-later (taudit 1.3.1 and later; separate program, not bundled)"),
}
ENGINES = ("docker", "podman")


def tool_env(name):
    """Variables a scanner needs for every invocation, including its version probe."""
    if name != "semgrep":
        return {}
    env = dict(SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0")
    if not os.environ.get("SSL_CERT_FILE") and Path(SYSTEM_CA_BUNDLE).is_file():
        env["SSL_CERT_FILE"] = SYSTEM_CA_BUNDLE
    return env


@dataclass
class Located:
    name: str
    path: str | None
    version: str | None
    problem: str | None

    @property
    def usable(self):
        return self.path is not None and self.problem is None


@dataclass
class Result:
    exit_code: int | None
    stdout: bytes
    stderr: str
    timed_out: bool = False
    truncated: bool = False


def search_path():
    extra = [p for p in os.getenv(TOOLS_PATH_ENV, "").split(os.pathsep) if p]
    return os.pathsep.join([*extra, str(runs.home() / "tools" / "bin"), os.getenv("PATH", "")])


def which(name):
    return shutil.which(name, path=search_path())


def _version_tuple(text):
    return tuple(int(part) for part in text.split("."))


def locate(name):
    tool = TOOLS[name]
    path = which(name)
    if path is None:
        return Located(name, None, None, f"{name} is not installed or not on the tool path. Install: {tool.install}")
    with tempfile.TemporaryDirectory(prefix="prism-tool-") as tmp:
        result = run([path, *tool.version_args], Path(tmp), timeout=60, extra_env=tool_env(name))
    match = re.search(tool.version_pattern, result.stdout.decode(errors="replace") + result.stderr)
    if result.exit_code != 0 or not match:
        return Located(name, path, None, f"{name} at {path} did not report a version (exit {result.exit_code}): "
                                         f"{first_error_line(result.stderr)}")
    version = match.group(1)
    if _version_tuple(version) < _version_tuple(tool.minimum):
        return Located(name, path, version, f"{name} {version} is older than the required {tool.minimum}. "
                                            f"Install: {tool.install}")
    return Located(name, path, version, None)


def engine():
    """A local container engine CLI, used only to read images that already exist locally."""
    for name in ENGINES:
        path = which(name)
        if path:
            return name, path
    return None, None


def engine_env(name, path):
    """DOCKER_HOST for the active Docker context, so Trivy can reach the engine under its private HOME.

    Docker Desktop on macOS serves only a per-user context socket (~/.docker/run/docker.sock) that Trivy
    does not discover by itself. Only a local unix socket is accepted; remote contexts are never followed.
    """
    if name != "docker" or os.environ.get("DOCKER_HOST"):
        return {}
    try:
        completed = subprocess.run([path, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
                                   capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    host = completed.stdout.strip()
    return {"DOCKER_HOST": host} if completed.returncode == 0 and host.startswith("unix://") else {}


def environment(workdir, extra=None):
    env = {k: os.environ[k] for k in _PASSTHROUGH if k in os.environ}
    env["PATH"] = search_path()
    env.update(HOME=str(workdir), TMPDIR=str(workdir), XDG_CACHE_HOME=str(Path(workdir) / ".cache"),
               XDG_CONFIG_HOME=str(Path(workdir) / ".config"), NO_COLOR="1")
    env.update(extra or {})
    return env


def _private_output(command, workdir, timeout, extra_env):
    """Capture sensitive JSON in bounded memory. Discard scanner diagnostics."""
    deadline = time.monotonic() + timeout
    try:
        process = subprocess.Popen(command, cwd=workdir, env=environment(workdir, extra_env),
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError as error:
        return Result(None, b"", f"could not start scanner: {error.strerror}")
    output = bytearray()
    with process.stdout, selectors.DefaultSelector() as selector:
        try:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    return Result(None, b"", "", timed_out=True)
                block = os.read(process.stdout.fileno(), 65536)
                if not block:
                    break
                if len(output) + len(block) > MAX_OUTPUT_BYTES:
                    return Result(None, b"", "", truncated=True)
                output.extend(block)
            code = process.wait(timeout=max(0, deadline - time.monotonic()))
            return Result(code, bytes(output), "")
        except subprocess.TimeoutExpired:
            return Result(None, b"", "", timed_out=True)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()


def run(command, workdir, timeout, extra_env=None, *, sensitive_output=False):
    """Run without a shell. Output beyond MAX_OUTPUT_BYTES is cut and flagged."""
    if sensitive_output:
        return _private_output(command, workdir, timeout, extra_env)
    with tempfile.TemporaryFile(dir=workdir) as out, tempfile.TemporaryFile(dir=workdir) as err:
        try:
            completed = subprocess.run([str(c) for c in command], cwd=workdir, env=environment(workdir, extra_env),
                                       stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=timeout)
            code, timed_out = completed.returncode, False
        except subprocess.TimeoutExpired:
            code, timed_out = None, True
        except OSError as error:
            return Result(None, b"", f"could not start {command[0]}: {error.strerror}")
        out.seek(0)
        stdout = out.read(MAX_OUTPUT_BYTES + 1)
        err.seek(0)
        stderr = err.read(65536).decode(errors="replace")
    truncated = len(stdout) > MAX_OUTPUT_BYTES
    return Result(code, stdout[:MAX_OUTPUT_BYTES], stderr, timed_out, truncated)


def first_error_line(text, limit=300):
    for line in text.splitlines():
        line = line.strip()
        if line and re.search(r"error|fatal|denied|not found|unauthorized|failed", line, re.I):
            return line[:limit]
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1][:limit] if lines else "no error output"
