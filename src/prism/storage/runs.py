"""Run history under $PRISM_HOME/runs/<run-id>/report.json, written atomically."""
import json
import os
import re
import tempfile
from pathlib import Path

from prism.contracts.report import upgrade

RUN_ID = re.compile(r"[a-f0-9]{32}")


def home():
    return Path(os.getenv("PRISM_HOME") or Path.home() / ".prism").expanduser().resolve()


def local_key():
    """Per-installation key for anchoring secret findings without storing the secret."""
    path = home() / "keys" / "finding-anchor.key"
    try:
        return path.read_bytes()
    except FileNotFoundError:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        key = os.urandom(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(key)
        return key


def _run_dir(run_id):
    if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
        raise ValueError(f"Invalid run ID: {run_id!r}")
    return home() / "runs" / run_id


def save(report):
    directory = _run_dir(report["run_id"])
    directory.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.mkdir(mode=0o700)
    target = directory / "report.json"
    fd, temporary = tempfile.mkstemp(prefix=".report-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(report, out, indent=2, sort_keys=True)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    dir_fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return target


def read(run_id):
    path = _run_dir(run_id) / "report.json"
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"No saved run with ID {run_id}.") from None
    except json.JSONDecodeError:
        raise ValueError(f"Saved run {run_id} is not valid JSON.") from None
    return upgrade(report)


def list_runs():
    """Summaries of readable runs, newest first."""
    summaries = []
    for path in (home() / "runs").glob("*/report.json"):
        if not RUN_ID.fullmatch(path.parent.name):
            continue
        try:
            report = read(path.parent.name)
        except (OSError, ValueError, KeyError):
            continue
        summaries.append(dict(run_id=report["run_id"], created=report["created"], decision=report["decision"],
                              root=report["project"]["root"], baseline_run_id=report.get("baseline_run_id"),
                              legacy=report.get("source_schema") is not None))
    return sorted(summaries, key=lambda s: s["created"], reverse=True)
