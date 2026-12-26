"""Shared Trivy invocation: private cache, advisory freshness and JSON parsing.

Scans never download advisories. `prism tools --update` provisions the
vulnerability database into PRISM's cache; a missing database fails the
vulnerability checks and an old one is reported as a coverage gap.
"""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from prism.scan import tools
from prism.storage import runs

CACHE_ENV = "PRISM_TRIVY_CACHE"
MAX_AGE_ENV = "PRISM_ADVISORY_MAX_AGE_DAYS"
DEFAULT_MAX_AGE_DAYS = 7
TIMEOUT = 1800


def cache_dir():
    path = Path(os.getenv(CACHE_ENV) or runs.home() / "cache" / "trivy").expanduser()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def _parse_time(text):
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None


def advisory_status(located, workdir):
    """Return (advisory dict, problem or None, stale message or None)."""
    result = tools.run([located.path, "version", "--format", "json", "--cache-dir", cache_dir()], workdir, 120)
    try:
        db = json.loads(result.stdout).get("VulnerabilityDB")
    except ValueError:
        db = None
    if not db or not db.get("UpdatedAt"):
        return None, ("Trivy has no vulnerability database in PRISM's cache. Run `prism tools --update` once with "
                      "network access to provision it."), None
    updated = _parse_time(db["UpdatedAt"])
    advisory = dict(source="trivy-db", version=db.get("Version"), updated_at=db.get("UpdatedAt"),
                    next_update=db.get("NextUpdate"), downloaded_at=db.get("DownloadedAt"))
    max_age = float(os.getenv(MAX_AGE_ENV) or DEFAULT_MAX_AGE_DAYS)
    stale = None
    if updated:
        age = (datetime.now(timezone.utc) - updated).total_seconds() / 86400
        advisory["age_days"] = round(age, 1)
        advisory["stale"] = age > max_age
        if advisory["stale"]:
            stale = (f"advisory data is {age:.0f} days old (updated {db['UpdatedAt'][:10]}; limit {max_age:g} days). "
                     "Run `prism tools --update`.")
    return advisory, None, stale


def run_json(located, arguments, workdir, timeout=TIMEOUT, extra_env=None):
    """Run trivy and parse its JSON report. Returns (data or None, result)."""
    command = [located.path, *arguments[:1], "--cache-dir", cache_dir(), "--format", "json", "--quiet",
               *arguments[1:]]
    result = tools.run(command, workdir, timeout, extra_env)
    try:
        data = json.loads(result.stdout) if result.exit_code == 0 else None
    except ValueError:
        data = None
    return data, result


def relative(target, root):
    path = Path(target)
    if path.is_absolute():
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            return path.as_posix()
    return path.as_posix()
