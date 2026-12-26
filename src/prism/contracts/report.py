"""Report contract `prism.report.v3`.

The full field reference is docs/release-0.3/report-contract.md. This module owns the
pieces every interface must agree on: finding identity, coverage states,
decision precedence and reading of earlier report versions.
"""
import hashlib

from prism.contracts import groups

SCHEMA = "prism.report.v3"
V2_SCHEMA = "prism.report.v2"
LEGACY_SCHEMA = 1

DECISIONS = ("PASS", "REVIEW", "BLOCK", "INCOMPLETE")
EXIT_CODES = {"PASS": 0, "REVIEW": 1, "BLOCK": 2, "INCOMPLETE": 3}
PRIORITIES = ("high", "medium", "low")

FILE_STATES = ("complete", "partial", "failed", "skipped")
JOB_STATES = ("resolved", "default-unknown", "unsupported")
COVERAGE_STATES = ("complete", "partial", "failed", "empty")

RUNTIME_NOTE = ("Permissions are reported as declared in workflow YAML. The token GitHub issues at run time "
                "can be narrower (repository or organization default, event type, reusable-workflow caller) "
                "and was not observed.")


def finding_key(rule, path, anchor):
    """Identity of a finding across runs. Line numbers and message text are deliberately excluded."""
    material = "\0".join(("prism.finding.v1", rule, path.replace("\\", "/"), anchor))
    return hashlib.sha256(material.encode()).hexdigest()[:32]


def coverage_state(files):
    if not files:
        return "empty"
    states = {f["state"] for f in files}
    if states <= {"failed", "skipped", "missing-tool"}:
        return "failed"
    if states == {"complete"}:
        return "complete"
    return "partial"


def checks_coverage(checks):
    """Overall coverage from per-check results; not-applicable checks do not count."""
    applicable = [dict(state=c["state"]) for c in checks if c["outcome"] != "not-applicable"]
    return coverage_state(applicable)


def decide(findings, coverage):
    """Decision precedence: BLOCK, then INCOMPLETE, then REVIEW, then PASS."""
    high = sum(f["priority"] == "high" for f in findings)
    gaps = [f for f in coverage.get("files", ()) if f["state"] != "complete"] + list(coverage.get("gaps", ()))
    incomplete = coverage.get("incomplete_checks") or []
    what = f"{len(incomplete)} check(s) incomplete: {', '.join(incomplete)}" if incomplete else f"{len(gaps)} gap(s)"
    if high:
        decision = "BLOCK"
        rationale = f"{high} high-priority finding(s) confirmed"
        if coverage["state"] != "complete":
            rationale += f"; coverage is {coverage['state']} ({what}) and is shown alongside"
    elif coverage["state"] != "complete":
        decision = "INCOMPLETE"
        rationale = ("none of the selected checks applied to this repository" if coverage["state"] == "empty"
                     else f"coverage is {coverage['state']}: {what}")
        if findings:
            rationale += f"; {len(findings)} finding(s) from the parts that were checked"
    elif findings:
        decision, rationale = "REVIEW", f"{len(findings)} finding(s) for review; every applicable check completed"
    else:
        decision, rationale = "PASS", "every applicable check completed; no findings for the checks in scope"
    return decision, rationale


def _legacy_check(report):
    files = report["coverage"].get("files", [])
    state = report["coverage"]["state"]
    outcome = ("not-applicable" if state == "empty" else "incomplete" if state != "complete"
               else "findings" if report["findings"] else "clean")
    return dict(id="gha.permissions", stage="pipelines", title="GitHub Actions token permissions (PRISM native)",
                version="1", tool="prism-native", tool_version="1", state=state if state != "empty" else "failed",
                outcome=outcome, reason=None, gaps=list(report["coverage"].get("gaps", [])), targets=[],
                scope=dict(files=[f["path"] for f in files]), notes=[], exit_codes=[],
                finding_count=len(report["findings"]), duration_ms=None)


def replace_report_path(value, old, new):
    if isinstance(value, str):
        return value.replace(old, new)
    if isinstance(value, list):
        return [replace_report_path(v, old, new) for v in value]
    if isinstance(value, dict):
        return {k: replace_report_path(v, old, new) for k, v in value.items()}
    return value


def upgrade(report):
    """Return a v3-shaped view of an earlier report without modifying the stored file.

    Reports saved before review items existed get items derived from their findings (`review_items_derived`).
    """
    project = report.get("project") or {}
    source = project.get("input") or {}
    safe_path = source.get("path")
    root = project.get("root")
    # RC1/RC2 restored the raw ZIP locator after scrubbing its input metadata.
    if (source.get("kind") == "zip" and isinstance(safe_path, str) and "[REDACTED]" in safe_path
            and isinstance(root, str) and root and root != safe_path):
        report = replace_report_path(report, root, safe_path)
        report["project"]["input"]["path_redacted"] = True
    view = _upgrade(report)
    if view.get("review_items") is None:
        view = dict(view, review_items=groups.build(view.get("findings") or [], view.get("checks") or []),
                    grouping=groups.describe(), review_items_derived=True)
    return view


def _upgrade(report):
    if report.get("schema") == SCHEMA:
        return report
    if report.get("schema") == V2_SCHEMA:
        view = dict(report, schema=SCHEMA, source_schema=V2_SCHEMA, inventory=None)
        view["findings"] = [dict(f, check="gha.permissions", stage="pipelines", tool="prism-native",
                                 target=f["file"]) for f in report["findings"]]
        view["checks"] = [_legacy_check(report)]
        return view
    if report.get("schema") != LEGACY_SCHEMA:
        raise ValueError(f"Unsupported report schema: {report.get('schema')!r}")
    findings = [dict(key=finding_key(f["rule"], f["file"], f"legacy-line={f['line']}"), rule=f["rule"],
                     rule_version="legacy", title=f["evidence"], priority="high" if f["priority"] == "block" else "medium",
                     file=f["file"], line=f["line"], job=None, scope=None, evidence=f["evidence"], unknowns=[],
                     check="gha.permissions", stage="pipelines", tool="prism-prototype", target=f["file"])
                for f in report.get("findings", [])]
    view = dict(
        schema=SCHEMA, source_schema=LEGACY_SCHEMA, run_id=report["id"], created=report["created"],
        scanner=dict(name="prism-prototype", version="0.1.0", checks={}, rules={}, tools={}),
        project=dict(id=None, root=None, revision=None), scope=dict(checks=[], include=[]), inventory=None,
        baseline_run_id=None, decision=report["decision"],
        decision_rationale="Report written by the PRISM 0.1 prototype; shown read-only and not comparable.",
        coverage=dict(state="partial", files=[], gaps=list(report.get("incomplete", []))),
        resolutions=[], findings=findings, notes=[], comparison=None)
    view["checks"] = [_legacy_check(view)]
    return view
