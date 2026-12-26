"""Static application security testing with Semgrep and PRISM's packaged rules."""
import json
import tempfile
from importlib import resources
from pathlib import Path

import yaml

from prism.scan import inventory as inv
from prism.scan import tools
from prism.scan.checks import Check, priority, text_anchor

VERSION = "2"
RULE_PACKS = {"python": "python.yml", "javascript": "javascript.yml", "typescript": "javascript.yml",
              "go": "go.yml", "java": "java.yml"}
TIMEOUT = 1800
MAX_TARGET_BYTES = 2_000_000
SKIP_REASONS = {"exceeded_size_limit": f"larger than Semgrep's {MAX_TARGET_BYTES:,}-byte limit; not analyzed",
                "semgrepignore_patterns_match": "excluded by an ignore pattern",
                "too_big": f"larger than Semgrep's {MAX_TARGET_BYTES:,}-byte limit; not analyzed",
                "minified": "detected as minified code; not analyzed",
                "binary": "detected as a binary file; not analyzed"}


def _rule_files():
    base = resources.files("prism.scan") / "rules" / "semgrep"
    return {name: Path(str(base / name)) for name in sorted(set(RULE_PACKS.values()))}


def rule_catalog():
    """Rule IDs, titles and remedies of the packaged rules (also the advice allowlist)."""
    catalog = {}
    for path in _rule_files().values():
        for rule in yaml.safe_load(path.read_text())["rules"]:
            catalog[rule["id"]] = dict(message=rule["message"], remedy=rule.get("metadata", {}).get("remedy"),
                                       severity=rule["severity"])
    return catalog


def _rule_id(check_id, known):
    for rule in known:
        if check_id == rule or check_id.endswith("." + rule):
            return rule
    return check_id


def run(root, inventory):
    check = Check("code.sast", "code", "Static analysis (SAST)", VERSION, "semgrep")
    present = inventory["languages"]
    supported = sorted(l for l in present if l in RULE_PACKS)
    unsupported = sorted(l for l in present if l not in RULE_PACKS)
    check.scope = dict(languages=supported, unsupported_languages=unsupported,
                       rule_packs=sorted({RULE_PACKS[l] for l in supported}))
    for lang in unsupported:
        check.gap(f"no PRISM SAST rules for {lang}; those source files were not analyzed")
    if not supported:
        if not unsupported:
            check.fail("not-applicable", "no source files in a language PRISM has SAST rules for")
        return check
    located = tools.locate("semgrep")
    check.tool_version = located.version
    if not located.usable:
        check.fail("missing-tool", located.problem)
        return check
    packs = _rule_files()
    catalog = rule_catalog()
    command = [located.path, "scan", "--json", "--verbose", "--metrics=off", "--disable-version-check",
               "--no-git-ignore", "--timeout", "60", "--max-target-bytes", str(MAX_TARGET_BYTES)]
    for name in check.scope["rule_packs"]:
        command += ["--config", packs[name]]
    for entry in inventory["excluded"]:
        command += ["--exclude", entry["path"]]
    command.append(root)
    with tempfile.TemporaryDirectory(prefix="prism-semgrep-") as tmp:
        result = tools.run(command, Path(tmp), TIMEOUT, tools.tool_env("semgrep"))
    check.exit_codes.append(result.exit_code)
    if result.timed_out:
        check.fail("failed", f"semgrep did not finish within {TIMEOUT} seconds")
        return check
    try:
        data = json.loads(result.stdout)
    except ValueError:
        check.fail("failed", f"semgrep exited {result.exit_code} without readable JSON: "
                             f"{tools.first_error_line(result.stderr)}")
        return check
    if result.exit_code not in (0, 1):
        check.gap(f"semgrep exited {result.exit_code}: {tools.first_error_line(result.stderr)}")
    root_text = str(root)

    def relative(path):
        p = Path(path)
        return (p.relative_to(root) if p.is_absolute() and root_text in str(p) else p).as_posix()

    paths = data.get("paths", {}) or {}
    scanned = sorted({relative(p) for p in paths.get("scanned", [])})
    skipped = {relative(s["path"]): s.get("reason") for s in paths.get("skipped") or [] if s.get("path")}
    eligible = sorted(p for p in inventory["files"]
                      if inv.LANGUAGES.get(Path(p).suffix.lower()) in RULE_PACKS)
    check.scope.update(files_eligible=len(eligible), files_scanned=len(scanned), scanned=scanned)
    if inventory.get("files_truncated"):
        check.gap("the inventory lists only part of the repository, so SAST coverage of the remaining files "
                  "could not be confirmed")
    repo_ignores = [p for p in inventory["files"] if p.rsplit("/", 1)[-1] == ".semgrepignore"]
    if repo_ignores:
        check.notes.append("Repository Semgrep ignore files applied: " + ", ".join(repo_ignores))
    scanned_set = set(scanned)

    def skip_reason(path):
        # Semgrep reports an ignored directory once, not each file inside it.
        parts = path.split("/")
        for end in range(len(parts), 0, -1):
            reason = skipped.get("/".join(parts[:end]))
            if reason:
                return reason
        return None

    builtin_excluded = 0
    for path in eligible:
        if path in scanned_set:
            continue
        reason = skip_reason(path)
        if reason == "semgrepignore_patterns_match" and not repo_ignores:
            builtin_excluded += 1
            check.target(path, "file", "excluded", "excluded by Semgrep's built-in ignore list (tests, build "
                         "output, minified or vendored code); not analyzed", counts_as_gap=False)
        elif reason:
            text = SKIP_REASONS.get(reason, f"skipped by Semgrep ({reason})")
            if reason == "semgrepignore_patterns_match":
                text = "excluded by the repository's .semgrepignore; not analyzed"
            check.target(path, "file", "skipped", text)
        else:
            check.target(path, "file", "skipped", "Semgrep did not report scanning this file")
    if builtin_excluded:
        check.notes.append(f"{builtin_excluded} source file(s) were excluded by Semgrep's built-in ignore list "
                           "(tests, build output, minified or vendored code) and were not analyzed; they are listed as excluded "
                           "targets.")
    errored = {}
    for error in data.get("errors", []):
        path = error.get("path")
        message = (error.get("message") or error.get("type") or "error")
        message = (message[0] if isinstance(message, list) else str(message)).splitlines()[0][:200]
        if path:
            errored[relative(path)] = message
        elif error.get("level") == "error":
            check.gap(f"semgrep reported an error: {message}")
    for path, message in sorted(errored.items()):
        check.target(path, "file", "partial", f"semgrep could not fully analyze this file: {message}")
    seen = {}
    texts = {}
    for item in data.get("results", []):
        path = relative(item["path"])
        rule = _rule_id(item.get("check_id", ""), catalog)
        start, end = item.get("start", {}), item.get("end", {})
        if path not in texts:
            try:
                texts[path] = (root / path).read_bytes()
            except OSError:
                texts[path] = b""
        snippet = texts[path][start.get("offset", 0):end.get("offset", 0)].decode(errors="replace")
        anchor = text_anchor(snippet, seen.setdefault((rule, path), {}))
        meta = catalog.get(rule, {})
        severity = item.get("extra", {}).get("severity")
        check.finding(rule, path, anchor, priority(severity), meta.get("message") or "Semgrep finding",
                      f"{meta.get('message') or 'Semgrep rule matched.'} Matched at {path}:{start.get('line')}.",
                      file=path, line=start.get("line"), service=inv.service_for(path, inventory),
                      severity=severity, remedy=meta.get("remedy"),
                      cwe=(item.get("extra", {}).get("metadata", {}) or {}).get("cwe"))
    return check
