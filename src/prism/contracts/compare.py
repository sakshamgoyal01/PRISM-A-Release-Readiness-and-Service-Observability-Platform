"""Compare a rerun with its baseline using finding identity and per-check coverage.

A baseline finding is RESOLVED only when the rerun scanned the same repository,
ran the same check with the same scanner and rule versions, completely covered
the finding's file, image or service, and the finding no longer appears.
Anything the rerun could not establish leaves the finding UNVERIFIED.
"""
import fnmatch
from pathlib import PurePosixPath

from prism.blackbox import repository
from prism.contracts import groups
from prism.contracts.report import SCHEMA

STATUSES = ("new", "persistent", "resolved", "unverified")
NATIVE = "gha.permissions"
FILE_CHECKS = ("code.sast", "code.secrets", "code.dependencies", "containers.config", "pipelines.taudit")
# Checks whose tool reports each target it examined; a target missing from the rerun's targets was not examined.
TARGET_EVIDENCE_CHECKS = ("code.dependencies", "containers.config", "pipelines.taudit")


def _incompatibility(base, current, current_root=None):
    reasons = []
    for label, report in (("baseline", base), ("rerun", current)):
        if report.get("source_schema") is not None or report.get("schema") != SCHEMA:
            reasons.append(f"the {label} report uses an earlier format")
    if not reasons:
        established, reason = repository.continuity(base["project"], current["project"], current_root)
        if not established:
            reasons.append(f"repository continuity could not be established: {reason}")
    return reasons


def _native_outcome(finding, files):
    entry = files.get(finding["file"])
    if entry is None:
        return "unverified", f"{finding['file']} was not present in the rerun"
    if entry["state"] in ("failed", "skipped"):
        return "unverified", f"the rerun could not check {finding['file']}: {entry.get('reason') or entry['state']}"
    if entry.get("file_gaps"):
        return "unverified", f"the rerun did not examine all of {finding['file']}: {'; '.join(entry['file_gaps'])}"
    job = next((j for j in entry.get("jobs", []) if j["job"] == finding["job"]), None)
    if job is None:
        if entry["state"] == "complete":
            return "resolved", f"job '{finding['job']}' is no longer defined in the fully checked workflow"
        return "unverified", f"job '{finding['job']}' was not found and the workflow was only partially checked"
    if job["state"] == "resolved":
        return "resolved", f"the rerun resolved job '{finding['job']}' permissions and the finding no longer applies"
    if job["state"] == "default-unknown":
        return "unverified", (f"job '{finding['job']}' now inherits the repository default, "
                              "which cannot be read from the repository")
    return "unverified", f"the rerun could not resolve job '{finding['job']}': {job.get('reason') or job['state']}"


def _check_outcome(finding, check, current):
    target = finding.get("target") or finding.get("file")
    if check is None:
        return "unverified", f"the rerun did not run check {finding['check']}"
    if check["outcome"] == "not-applicable":
        return "unverified", f"check {check['id']} did not apply in the rerun ({check.get('reason')})"
    if check["state"] in ("missing-tool", "failed") and not check["targets"]:
        return "unverified", f"check {check['id']} could not run in the rerun: {check.get('reason')}"
    if finding.get("rule_version") and finding["rule_version"] != _rule_version(check):
        return "unverified", (f"check {check['id']} ran with a different scanner or rule version "
                              f"({finding['rule_version']} then, {_rule_version(check)} now)")
    if check["id"] == "gha.references":
        for ref in check["scope"].get("references", []):
            if (ref["state"] == "present" and ref["file"] == finding["file"] and ref["job"] == finding["job"]
                    and ref["step"] == finding["step"] and f"missing-{ref['kind']}" == finding["rule"]
                    and (ref.get("step_id") or (ref["reference"] == finding["reference"]
                                                and ref["target"] == finding["reference_target"]))):
                return "resolved", f"{ref['file']}:{ref['line']} {ref['job']}/{ref['step']}: {ref['reason']}"
        return "unverified", "no verified target for the original workflow, job and step"
    if check["state"] in ("missing-tool", "failed"):
        return "unverified", f"check {check['id']} could not run in the rerun: {check.get('reason')}"
    if (check.get("scope", {}).get("advisories") or {}).get("stale"):
        return "unverified", f"{check['id']} used stale advisory data"
    entry = next((t for t in check["targets"] if t["id"] == target), None)
    if check["id"] == "pipelines.trial":
        if (entry and entry.get("image") == finding.get("runner_image")
                and finding.get("trial_step") in entry.get("passed_steps", [])):
            return "resolved", "The previously failing step passed in the local trial."
        return "unverified", "The previously failing step has no matching successful trial."
    if entry is not None:
        if entry["state"] != "complete":
            return "unverified", f"the rerun did not fully cover {target}: {entry.get('reason') or entry['state']}"
        if (check["id"] == "code.dependencies" and fnmatch.fnmatchcase(PurePosixPath(target).name, "requirements*.txt")
                and not entry.get("pins_verified")):
            return "unverified", f"the rerun lacks evidence that Trivy assessed the declared versions in {target}"
        return "resolved", f"{target} was fully covered by the rerun and the finding no longer appears"
    if check["id"] not in FILE_CHECKS:
        return "unverified", f"{target} was not covered by the rerun"
    files = set((current.get("inventory") or {}).get("files") or [])
    if target not in files:
        return "unverified", f"{target} was not present in the rerun"
    scanned = check.get("scope", {}).get("scanned")
    if scanned is not None:
        if target not in set(scanned):
            return "unverified", f"{check['tool']} did not report scanning {target} in the rerun"
        return "resolved", f"{check['tool']} scanned {target} in the rerun and the finding no longer appears"
    if check["id"] in TARGET_EVIDENCE_CHECKS:
        return "unverified", f"{check['tool']} did not report examining {target} in the rerun"
    if check["state"] != "complete":
        return "unverified", f"check {check['id']} was incomplete in the rerun: {check.get('reason') or 'partial'}"
    return "resolved", f"check {check['id']} completed over {target} and the finding no longer appears"


def _rule_version(check):
    return f"{check['tool']}@{check['tool_version'] or 'unknown'}/{check['id']}@{check['version']}"


def _review_items(base, current, entries, reasons):
    """Compare review items. An item is resolved only when every one of its baseline observations is resolved."""
    by_key = {e["key"]: e for e in entries}
    base_items, current_items = groups.items_of(base), groups.items_of(current)
    current_by_key = {i["key"]: i for i in current_items}
    base_keys = {i["key"] for i in base_items}
    out = []
    for item in base_items:
        members = [by_key[k] for k in item.get("members") or [] if k in by_key]
        lost = [dict(check=m["check"], status=m["status"], reason=m["reason"]) for m in members
                if m["status"] not in ("persistent",)]
        entry = dict(key=item["key"], title=item.get("title"), component=(item.get("component") or {}).get("label"),
                     priority=item.get("priority"), checks=item.get("checks"), members=item.get("members"),
                     member_statuses=[dict(key=m["key"], check=m["check"], status=m["status"]) for m in members])
        if reasons:
            entry.update(status="unverified", reason="runs are not comparable: " + "; ".join(reasons),
                         missing_sources=[])
        elif item["key"] in current_by_key:
            now = current_by_key[item["key"]]
            missing = [m for m in lost if m["check"] not in (now.get("checks") or [])]
            entry.update(status="persistent", missing_sources=[m["check"] for m in missing],
                         reason="still present" + ("".join(f"; not re-observed by {m['check']}: {m['reason']}"
                                                          for m in missing)))
        else:
            statuses = {m["status"] for m in members}
            if statuses == {"resolved"}:
                status, reason = "resolved", "every observation was re-examined and no longer appears: " + "; ".join(
                    f"{m['check']}: {m['reason']}" for m in members)
            elif "persistent" in statuses:
                status, reason = "persistent", "an observation is still present under a different review item"
            else:
                status = "unverified"
                reason = "not every observation could be re-examined: " + "; ".join(
                    f"{m['check']} {m['status']}: {m['reason']}" for m in members if m["status"] != "resolved")
            entry.update(status=status, reason=reason,
                         missing_sources=[m["check"] for m in members if m["status"] == "unverified"])
        out.append(entry)
    for item in current_items:
        if item["key"] not in base_keys:
            out.append(dict(key=item["key"], title=item.get("title"),
                            component=(item.get("component") or {}).get("label"), priority=item.get("priority"),
                            checks=item.get("checks"), members=item.get("members"), member_statuses=[],
                            status="new", reason="not present in the baseline run", missing_sources=[]))
    return out


def compare(base, current, current_root=None):
    reasons = _incompatibility(base, current, current_root)
    current_by_key = {f["key"]: f for f in current["findings"]}
    base_keys = {f["key"] for f in base["findings"]}
    files = {f["path"]: f for f in current["coverage"].get("files", [])}
    checks = {c["id"]: c for c in current.get("checks", [])}
    native_rules = current["scanner"].get("rules", {})
    entries = []

    def entry_for(finding, **extra):
        return dict(key=finding["key"], check=finding.get("check", NATIVE), rule=finding["rule"],
                    target=finding.get("target") or finding.get("file"), file=finding.get("file"),
                    job=finding.get("job"), scope=finding.get("scope"), service=finding.get("service"),
                    image=finding.get("image"), endpoint=finding.get("endpoint"), **extra)

    for finding in base["findings"]:
        entry = entry_for(finding, baseline_line=finding.get("line"), current_line=None)
        check_id = finding.get("check", NATIVE)
        if reasons:
            entry.update(status="unverified", reason="runs are not comparable: " + "; ".join(reasons))
        elif check_id == NATIVE and native_rules.get(finding["rule"]) != finding["rule_version"]:
            entry.update(status="unverified", reason=f"rule {finding['rule']} changed version between runs")
        elif finding["key"] in current_by_key:
            now = current_by_key[finding["key"]]
            moved = now.get("file") != finding.get("file") or now.get("line") != finding.get("line")
            entry.update(status="persistent", current_line=now.get("line"),
                         reason=(f"still present; moved from line {finding.get('line')} to {now.get('line')}" if moved
                                 else "still present at the same location"))
        elif check_id == NATIVE:
            if NATIVE not in checks:
                status, reason = "unverified", f"the rerun did not run check {NATIVE}"
            else:
                status, reason = _native_outcome(finding, files)
            entry.update(status=status, reason=reason)
        else:
            status, reason = _check_outcome(finding, checks.get(check_id), current)
            entry.update(status=status, reason=reason)
        entries.append(entry)
    for finding in current["findings"]:
        if finding["key"] not in base_keys:
            entries.append(entry_for(finding, baseline_line=None, current_line=finding.get("line"), status="new",
                                     reason="not present in the baseline run"))
    summary = {s: sum(e["status"] == s for e in entries) for s in STATUSES}
    items = _review_items(base, current, entries, reasons)
    policy_change = {}
    if base.get("policy") or current.get("policy"):
        for name, report in (("baseline", base), ("current", current)):
            policy = report.get("policy") or {}
            policy_change[name] = dict(decision=report["decision"], rationale=report["decision_rationale"],
                                       **{k: policy.get(k) for k in ("environment", "version", "sha256", "evaluated_at")})
        if not reasons:
            previous = {o["fingerprint"]: o for o in (base.get("policy") or {}).get("outcomes", [])}
            changes = []
            for outcome in (current.get("policy") or {}).get("outcomes", []):
                old = previous.get(outcome["fingerprint"])
                if old and old != outcome and any(old[k] != outcome[k] for k in
                        ("rule_version", "effect", "configured_effect", "waivers")):
                    changes.append(dict(fingerprint=outcome["fingerprint"], selector=outcome["selector"],
                                        before=old, after=outcome))
            policy_change["changed_outcomes"] = changes
    return dict(**({"policy_decisions": policy_change} if policy_change else {}), baseline_run_id=base["run_id"], rerun_run_id=current["run_id"], comparable=not reasons,
                incompatibility=reasons, summary=summary, findings=entries,
                review_summary={s: sum(e["status"] == s for e in items) for s in STATUSES}, review_items=items)
