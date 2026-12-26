"""Secret detection with Gitleaks.

Gitleaks runs with PRISM's own configuration (its default rules plus PRISM's
directory exclusions), so a .gitleaks.toml inside the scanned repository cannot
replace the rules. A .gitleaksignore file or inline gitleaks:allow comments in
the repository are honored and recorded as notes. Its raw report is parsed from a bounded in-memory pipe. Secret values are never stored: each
finding is anchored by a keyed hash, and the values are handed back to the
coordinator so they can be scrubbed from everything it writes.
"""
import hashlib
import hmac
import json
import os
import re
import tempfile
from pathlib import Path

from prism.scan import inventory as inv
from prism.scan import tools
from prism.scan.checks import Check
from prism.storage import runs

VERSION = "2"
TIMEOUT = 1800
MAX_TARGET_MEGABYTES = 10


def _config(excluded):
    paths = ",\n  ".join("'''(^|/)" + re.escape(e["path"]) + "(/|$)'''" for e in excluded)
    return ("[extend]\nuseDefault = true\n\n[[allowlists]]\ndescription = \"PRISM exclusions\"\npaths = [\n  "
            + (paths or "'''^$'''") + "\n]\n")


def run(root, inventory):
    check = Check("code.secrets", "code", "Secret detection", VERSION, "gitleaks")
    check.scope = dict(files=inventory["file_count"], excluded=[e["path"] for e in inventory["excluded"]],
                       configuration="gitleaks default rules; repository gitleaks configuration ignored")
    configured = os.getenv("PRISM_SECRET_MAX_FILE_MB", str(MAX_TARGET_MEGABYTES))
    try:
        max_mb = int(configured)
        if max_mb <= 0:
            raise ValueError
    except ValueError:
        check.fail("failed", "PRISM_SECRET_MAX_FILE_MB must be a positive integer.")
        return check, set()
    check.scope["max_file_mb"] = max_mb
    values = set()
    if not inventory["file_count"]:
        check.fail("not-applicable", "the repository has no files to examine")
        return check, values
    ignores = [p for p in inventory["files"] if p.rsplit("/", 1)[-1] == ".gitleaksignore"]
    if ignores:
        check.notes.append("Repository suppressions applied from: " + ", ".join(ignores))
    located = tools.locate("gitleaks")
    check.tool_version = located.version
    if not located.usable:
        check.fail("missing-tool", located.problem)
        return check, values
    with tempfile.TemporaryDirectory(prefix="prism-gitleaks-") as tmp:
        workdir = Path(tmp)
        config = workdir / "prism-gitleaks.toml"
        config.write_text(_config(inventory["excluded"]))
        result = tools.run([located.path, "dir", root, "--config", config, "--report-format", "json",
                            "--report-path", "-", "--no-banner", "--no-color", "--exit-code", "0",
                            "--log-level", "error", "--max-target-megabytes", str(max_mb)],
                           workdir, TIMEOUT, sensitive_output=True)
        check.exit_codes.append(result.exit_code)
        try:
            data = json.loads(result.stdout)
        except ValueError:
            data = None
    if result.timed_out:
        check.fail("failed", f"gitleaks did not finish within {TIMEOUT} seconds")
        return check, values
    if result.truncated:
        check.fail("failed", f"gitleaks JSON exceeded the {tools.MAX_OUTPUT_BYTES:,}-byte in-memory limit")
        return check, values
    if not isinstance(data, list) or result.exit_code not in (0, 1):
        check.fail("failed", f"gitleaks exited {result.exit_code}: {tools.first_error_line(result.stderr)}")
        return check, values
    if inventory.get("files_truncated"):
        check.gap("the inventory lists only part of the repository, so secret-scan coverage of the remaining "
                  "files could not be confirmed")
    limit = max_mb * 1_000_000
    for path in inventory["files"]:
        try:
            size = (Path(root) / path).stat().st_size
        except OSError:
            continue
        if size > limit:
            check.target(path, "file", "skipped", f"larger than Gitleaks' {max_mb} MB limit "
                         f"({size:,} bytes); not scanned for secrets")
    key = runs.local_key()
    seen = {}
    for leak in data:
        secret = leak.get("Secret") or leak.get("Match") or ""
        if secret:
            values.add(secret)
        match = leak.get("Match")
        if match and match != secret:
            values.add(match)
        path = Path(leak.get("File", ""))
        path = (path.relative_to(root) if path.is_absolute() and str(root) in str(path) else path).as_posix()
        rule = leak.get("RuleID", "unknown")
        digest = hmac.new(key, f"{rule}\0{secret}".encode(), hashlib.sha256).hexdigest()[:16]
        seen[(rule, path, digest)] = seen.get((rule, path, digest), 0) + 1
        anchor = f"secret={digest};n={seen[(rule, path, digest)]}"
        description = leak.get("Description") or rule
        line = leak.get("StartLine")
        check.finding(rule, path, anchor, "high", f"Secret detected: {description}",
                      f"Gitleaks rule {rule} matched at {path}:{line} ({description.rstrip('.')}). The value is "
                      "redacted and was not stored.", file=path, line=line, service=inv.service_for(path, inventory), severity="HIGH",
                      remedy="Revoke or rotate the credential, remove it from the source and its history, and load "
                             "it from a secret store or environment variable at run time.")
    return check, values
