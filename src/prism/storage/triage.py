"""Local triage of findings under $PRISM_HOME/triage/<project-id>.json, keyed by finding key.

Triage is bookkeeping for the person reviewing findings. It never changes a report,
its decision or a comparison; only a rerun of the checks can show that a finding is fixed.
"""
import fcntl
import json
import os
import re
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone

from prism.storage import runs

STATUSES = ("open", "in progress", "accepted risk", "false positive")
PROJECT_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
MAX_NOTE = 500


class TriageError(ValueError):
    """Raised when a project's local triage file cannot be read or validated."""


def _path(project_id):
    if not isinstance(project_id, str) or not PROJECT_ID.fullmatch(project_id):
        raise ValueError(f"Invalid project ID: {project_id!r}")
    return runs.home() / "triage" / f"{project_id}.json"


@contextmanager
def _lock(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_path = path.with_suffix(".lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _read(path):
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except UnicodeDecodeError as error:
        raise TriageError(f"Triage file {path} is damaged (invalid UTF-8): {error.reason}") from error
    except OSError as error:
        raise TriageError(f"Could not read triage file {path}: {error}") from error
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        raise TriageError(
            f"Triage file {path} is damaged (invalid JSON at line {error.lineno}): {error.msg}"
        ) from error
    if not isinstance(data, dict):
        raise TriageError(f"Triage file {path} is damaged: expected a JSON object.")
    entries = {}
    for key, value in data.items():
        if not isinstance(key, str) or not isinstance(value, dict) or value.get("status") not in STATUSES:
            raise TriageError(f"Triage file {path} is damaged: invalid entry for {key!r}.")
        if "note" in value and not isinstance(value["note"], str):
            raise TriageError(f"Triage file {path} is damaged: note for {key!r} must be text.")
        if "updated" in value and not isinstance(value["updated"], str):
            raise TriageError(f"Triage file {path} is damaged: updated timestamp for {key!r} must be text.")
        entries[key] = value
    return entries


def load(project_id):
    return _read(_path(project_id))


def update(project_id, keys, status, note=None, *, inherited=None):
    """Set the status (and, if given, the note) of each finding key; returns the new triage map."""
    if status not in STATUSES:
        raise ValueError(f"Unknown triage status: {status!r}")
    path = _path(project_id)
    with _lock(path):
        entries = _read(path)
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for key in keys:
            fallbacks = (inherited or {}).get(key, ())
            prior = next((entries[k] for k in [key, *fallbacks] if k in entries), {})
            entry = dict(prior, status=status, updated=stamp)
            if note is not None:
                entry["note"] = note.strip()[:MAX_NOTE]
            if status == "open" and not entry.get("note") and not any(k in entries for k in fallbacks):
                entries.pop(key, None)
            else:
                entries[key] = entry
        fd, temporary = tempfile.mkstemp(prefix=".triage-", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                json.dump(entries, out, indent=2, sort_keys=True)
            os.replace(temporary, path)
        except BaseException:
            os.unlink(temporary)
            raise
        return entries
