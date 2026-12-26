"""CI/CD checks, run after the application and container checks.

Two checks with distinct, honest labels:

- gha.permissions: PRISM's native GitHub Actions token-permission check
  (declared workflow and job permissions with source locations and unknown
  runtime grants). It implements only taudit's permission rules, and is not a
  taudit scan.
- pipelines.taudit: the taudit executable's full rule set over every pipeline
  definition of a provider taudit supports. taudit runs from a private
  directory because it writes an audit trail into its working directory.
"""
import json
import tempfile
from pathlib import Path

from prism.blackbox import engine, rules
from prism.contracts.report import coverage_state
from prism.scan import tools
from prism.scan.checks import Check, priority

TAUDIT_VERSION = "2"
TAUDIT_PROVIDERS = {"github-actions": "github-actions", "gitlab-ci": "gitlab", "azure-pipelines": "azure-devops",
                    "bitbucket-pipelines": "bitbucket"}
TIMEOUT = 300


def run_native(root, inventory):
    check = Check(rules.CHECK, "pipelines", "GitHub Actions token permissions (PRISM native)", rules.CHECK_VERSION,
                  "prism-native", tool_version=rules.CHECK_VERSION)
    workflows = [c["path"] for c in inventory["ci"] if c["provider"] == "github-actions"
                 and c["path"].startswith(".github/workflows/")]
    check.scope = dict(provider="github-actions", rules=sorted(rules.RULES), include=list(engine.SCOPE["include"]))
    files, resolutions, findings, gaps, digests = engine.scan_workflows(root)
    if not files and not gaps and not workflows:
        check.fail("not-applicable", "no GitHub Actions workflows in .github/workflows")
        return check, dict(files=[], gaps=[]), [], digests
    for item in findings:
        item.update(check=check.id, stage=check.stage, tool=check.tool, target=item["file"], service=None,
                    severity=item["priority"].upper())
    check.findings = findings
    check.scope["files"] = [f["path"] for f in files]
    state = coverage_state(files)
    for entry in files:
        if entry["state"] != "complete":
            detail = entry.get("reason") or "; ".join(entry.get("gaps", []))
            check.gaps.append(f"{entry['path']}: {entry['state']}" + (f" ({detail})" if detail else ""))
        for job in entry.get("jobs", []):
            if job["state"] == "unsupported":
                check.gaps.append(f"{entry['path']} job '{job['job']}': {job['reason']}")
    check.gaps.extend(gaps)
    if state == "empty":
        check.fail("failed", "; ".join(gaps) or "no workflow files could be checked")
    elif state != "complete" or gaps:
        check.state = "failed" if state == "failed" else "partial"
    return check, dict(files=files, gaps=gaps), resolutions, digests


def run_taudit(root, inventory):
    check = Check("pipelines.taudit", "pipelines", "Pipeline authority analysis (taudit)", TAUDIT_VERSION, "taudit")
    definitions = inventory["ci"]
    supported = [c for c in definitions if c["provider"] in TAUDIT_PROVIDERS]
    check.scope = dict(files=[dict(provider=c["provider"], path=c["path"]) for c in supported],
                       unsupported=[dict(provider=c["provider"], path=c["path"]) for c in definitions
                                    if c["provider"] not in TAUDIT_PROVIDERS],
                       rules="taudit built-in rule set of the recorded taudit version")
    if not definitions:
        check.fail("not-applicable", "no CI/CD pipeline definitions were found")
        return check
    for entry in check.scope["unsupported"]:
        check.target(entry["path"], "pipeline", "skipped",
                     f"{entry['provider']} pipelines are not supported by taudit or PRISM; not analyzed")
    if not supported:
        return check
    located = tools.locate("taudit")
    check.tool_version = located.version
    if not located.usable:
        check.fail("missing-tool", located.problem)
        return check
    for entry in supported:
        with tempfile.TemporaryDirectory(prefix="prism-taudit-") as tmp:
            # taudit includes its input path in fingerprints. Keep that argument stable
            # while directing audit files to its own private working directory.
            (Path(tmp) / "project").symlink_to(root, target_is_directory=True)
            result = tools.run([located.path, "scan", "--format", "json", "--no-color", Path("project") / entry["path"]],
                               Path(tmp), TIMEOUT)
        check.exit_codes.append(result.exit_code)
        try:
            data = json.loads(result.stdout) if result.exit_code == 0 else None
        except ValueError:
            data = None
        if data is None:
            reason = (f"taudit did not finish within {TIMEOUT} seconds" if result.timed_out else
                      f"taudit exited {result.exit_code}: {tools.first_error_line(result.stderr)}")
            check.target(entry["path"], "pipeline", "failed", reason, provider=entry["provider"])
            continue
        summary = data.get("summary") or {}
        completeness = summary.get("completeness", "complete")
        gaps = [g.get("reason") if isinstance(g, dict) else str(g) for g in summary.get("completeness_gaps") or []]
        check.target(entry["path"], "pipeline", "complete" if completeness == "complete" else "partial",
                     None if completeness == "complete" else f"taudit graph is {completeness}: {'; '.join(gaps)}",
                     provider=entry["provider"], taudit_findings=len(data.get("findings") or []))
        seen = {}
        nodes = {n.get("id"): n for n in (data.get("graph") or {}).get("nodes") or [] if isinstance(n, dict)}
        for item in data.get("findings") or []:
            involved = [nodes[i] for i in item.get("nodes_involved") or [] if i in nodes]
            jobs = sorted({(n.get("metadata") or {}).get("job_name") for n in involved
                           if n.get("kind") == "step" and (n.get("metadata") or {}).get("job_name")})
            grants = sorted({str((n.get("metadata") or {}).get("permissions")) for n in involved
                             if n.get("kind") == "identity" and (n.get("metadata") or {}).get("permissions")})
            rule = item.get("rule_id") or item.get("category") or "unknown"
            fingerprint = item.get("fingerprint") or item.get("message", "")
            seen[(rule, fingerprint)] = seen.get((rule, fingerprint), 0) + 1
            recommendation = item.get("recommendation")
            remedy = (recommendation.get("text") or recommendation.get("summary") if isinstance(recommendation, dict)
                      else recommendation if isinstance(recommendation, str) else None)
            check.finding(rule, entry["path"], f"fp={fingerprint};n={seen[(rule, fingerprint)]}",
                          priority(item.get("severity")), item.get("category", rule).replace("_", " "),
                          f"taudit {rule} ({item.get('severity')}): {item.get('message', '')}", file=entry["path"],
                          line=None, service=None, severity=str(item.get("severity", "")).upper(), remedy=remedy,
                          provider=entry["provider"], category=item.get("category"),
                          job=jobs[0] if len(jobs) == 1 else None, jobs=jobs,
                          grant=grants[0] if len(grants) == 1 else None)
    return check
