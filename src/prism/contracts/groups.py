"""Review items: one item per issue, grouping findings that independent checks report for the same component.

Grouping is conservative. Findings join one item only under a named equivalence rule that
matches on recorded evidence for the same issue and the same component; similar titles or
severities never group findings. Every other finding is its own review item, keyed by its
finding key, so labels given to findings before grouping existed still apply.

Each item records its affected component, severity, confidence and a short rationale tied
to its observations, and the ordering used by every interface is defined here.
"""
import hashlib

VERSION = "1"
CHECK_ORDER = ("code.sast", "code.secrets", "code.dependencies", "containers.config", "containers.images",
               "runtime.passive", "gha.permissions", "pipelines.taudit", "gha.references", "pipelines.trial")
PRIORITIES = ("high", "medium", "low")
CONFIDENCE = ("high", "medium", "low")
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "ERROR": 3, "MEDIUM": 2, "MODERATE": 2, "WARNING": 2, "LOW": 1,
                 "INFO": 1, "NOTE": 1, "NEGLIGIBLE": 1}
EQUIVALENCE = {
    "github-token-write-all": dict(
        version="1", checks=("gha.permissions", "pipelines.taudit"),
        description="A GitHub Actions job's token declared with `permissions: write-all`: PRISM's native "
                    "gha.permissions.write-all finding for job J, and taudit's over_privileged_identity finding "
                    "whose graph names exactly job J and the grant write-all, in the same workflow file."),
}
COPIED = ("check", "stage", "tool", "rule", "rule_version", "title", "target", "file", "line", "service", "job",
          "scope", "image", "image_kind", "layer", "digest", "runtime_service", "endpoint", "package", "installed",
          "fixed", "ecosystem", "cwe", "remedy", "evidence", "unknowns", "provider", "category")


def describe():
    return dict(version=VERSION, rules={name: dict(version=r["version"], checks=list(r["checks"]),
                                                   description=r["description"]) for name, r in EQUIVALENCE.items()})


def equivalence(finding):
    """(rule, component) when the finding falls under an equivalence rule, else None."""
    check = finding.get("check", "gha.permissions")
    if check == "gha.permissions" and finding.get("rule") == "gha.permissions.write-all" and finding.get("job"):
        return "github-token-write-all", dict(kind="workflow-job", file=finding["file"], job=finding["job"])
    if (check == "pipelines.taudit" and finding.get("rule") == "over_privileged_identity"
            and finding.get("provider") == "github-actions" and finding.get("grant") == "write-all"
            and finding.get("job") and finding.get("file")):
        return "github-token-write-all", dict(kind="workflow-job", file=finding["file"], job=finding["job"])
    return None


def group_key(rule, component):
    material = "\0".join(("prism.review.v1", rule, component["kind"], component["file"], component["job"]))
    return hashlib.sha256(material.encode()).hexdigest()[:32]


def component_of(finding):
    check = finding.get("check", "gha.permissions")
    if check == "code.dependencies":
        return dict(kind="package", label=f"{finding.get('package')} {finding.get('installed')} "
                                          f"({finding.get('file') or finding.get('target')})")
    if check == "containers.images":
        return dict(kind="image-package", label=f"{finding.get('package')} {finding.get('installed')} in image "
                                                f"{finding.get('image')}")
    if check == "runtime.passive":
        return dict(kind="endpoint", label=f"{finding.get('runtime_service')} {finding.get('endpoint')}")
    if finding.get("job"):
        return dict(kind="workflow-job", label=f"{finding.get('file') or finding.get('target')}#{finding['job']}")
    return dict(kind="file", label=finding.get("file") or finding.get("target") or "?")


def severity_rank(severity):
    return SEVERITY_RANK.get(str(severity or "").upper(), 0)


def _priority_index(priority):
    return PRIORITIES.index(priority) if priority in PRIORITIES else len(PRIORITIES)


def _check_index(check):
    return CHECK_ORDER.index(check) if check in CHECK_ORDER else len(CHECK_ORDER)


def location_key(finding):
    return (finding.get("file") or finding.get("target") or finding.get("image") or
            finding.get("runtime_service") or "", finding.get("line") or 0, finding.get("endpoint") or "",
            finding.get("package") or "", finding.get("installed") or "")


def _member_order(finding):
    return (_priority_index(finding.get("priority")), -severity_rank(finding.get("severity")),
            _check_index(finding.get("check", "gha.permissions")), location_key(finding), finding.get("key") or "")


def order_key(item):
    """Shared ordering: priority, confidence, severity, check order, location, then review-item key."""
    confidence = CONFIDENCE.index(item["confidence"]) if item.get("confidence") in CONFIDENCE else len(CONFIDENCE)
    return (_priority_index(item.get("priority")), confidence, -severity_rank(item.get("severity")),
            _check_index(item.get("check", "gha.permissions")), location_key(item), item.get("key") or "")


def _exact(finding):
    if finding.get("line"):
        return f"location ({finding.get('file') or finding.get('target')}:{finding['line']})"
    if finding.get("package") and finding.get("installed"):
        return f"package version ({finding['package']} {finding['installed']})"
    if finding.get("digest"):
        return "image digest"
    if finding.get("endpoint"):
        return f"endpoint ({finding['endpoint']})"
    return None


def _target_state(finding, checks):
    check = checks.get(finding.get("check", "gha.permissions"))
    if not check:
        return None
    if (check.get("scope", {}).get("advisories") or {}).get("stale"):
        return f"{check['id']} used stale advisory data"
    target = finding.get("target") or finding.get("file")
    entry = next((t for t in check.get("targets") or [] if t.get("id") == target), None)
    if entry is not None and entry.get("state") not in ("complete", None):
        return f"{check['id']} covered {target} only partially ({entry.get('reason') or entry['state']})"
    return None


def _counterpart(check_id, component, checks):
    check = checks.get(check_id)
    if check is None:
        return f"{check_id} was not run, so this could not be corroborated"
    if check.get("outcome") == "not-applicable" or check.get("state") in ("missing-tool", "failed"):
        return f"{check_id} could not corroborate this: {check.get('reason') or check.get('state')}"
    entry = next((t for t in check.get("targets") or [] if t.get("id") == component["file"]), None)
    if entry is not None and entry.get("state") != "complete":
        return f"{check_id} did not fully examine {component['file']}: {entry.get('reason') or entry['state']}"
    return f"{check_id} examined {component['file']} and did not report job '{component['job']}'"


def _lower(confidence):
    return CONFIDENCE[min(CONFIDENCE.index(confidence) + 1, len(CONFIDENCE) - 1)]


def _item(key, members, checks, rule=None, component=None):
    members = sorted(members, key=_member_order)
    primary = members[0]
    item = {field: primary.get(field) for field in COPIED if field in primary}
    if primary.get("legacy_key"):
        item["legacy_key"] = primary["legacy_key"]
    item["check"] = primary.get("check", "gha.permissions")
    present = list(dict.fromkeys(m.get("check", "gha.permissions") for m in members))
    priority = PRIORITIES[min(_priority_index(m.get("priority")) for m in members)] \
        if any(m.get("priority") in PRIORITIES for m in members) else primary.get("priority")
    strongest = max(members, key=lambda m: severity_rank(m.get("severity")))
    missing = []
    if len(present) >= 2:
        confidence = "high"
        reason = f"reported independently by {len(present)} checks ({', '.join(present)})"
    else:
        exact = _exact(primary)
        confidence = "medium" if exact else "low"
        reason = (f"single source ({primary.get('tool')}) with an exact {exact}" if exact else
                  f"single source ({primary.get('tool')}) without a line number, package version, image digest "
                  "or endpoint")
        if not exact:
            missing.append(f"{primary.get('tool')} did not report a line number for this observation")
    partial = [text for m in members if (text := _target_state(m, checks))]
    if partial:
        confidence = _lower(confidence)
        reason += "; lowered because " + "; ".join(partial)
        missing.extend(partial)
    if rule:
        for check_id in EQUIVALENCE[rule]["checks"]:
            if check_id not in present:
                missing.append(_counterpart(check_id, component, checks))
    lead = sorted(members, key=lambda m: (_priority_index(m.get("priority")), -severity_rank(m.get("severity"))))[0]
    rationale = (f"{str(priority).capitalize()} priority: {lead.get('tool')} reports {lead.get('rule')} with severity "
                 f"{lead.get('severity') or 'unrated'}")
    others = [m for m in members if m is not lead]
    if others:
        rationale += "; corroborated by " + ", ".join(
            f"{m.get('tool')} {m.get('rule')} ({m.get('severity') or 'unrated'})" for m in others)
    rationale += f". Confidence {confidence}: {reason}."
    if component is None:
        component = component_of(primary)
    else:
        component = dict(component, label=f"{component['file']}#{component['job']}")
    item.update(
        key=key, equivalence=rule, component=component, priority=priority, severity=strongest.get("severity"),
        confidence=confidence, confidence_reason=reason, missing_evidence=missing, rationale=rationale,
        checks=present, members=[m.get("key") for m in members],
        sources=[dict(key=m.get("key"), check=m.get("check", "gha.permissions"), tool=m.get("tool"),
                      rule=m.get("rule"), rule_version=m.get("rule_version"), severity=m.get("severity"),
                      priority=m.get("priority"), image=m.get("image"), layer=m.get("layer"),
                      runtime_service=m.get("runtime_service"), endpoint=m.get("endpoint"), file=m.get("file"), line=m.get("line"), job=m.get("job"),
                      target=m.get("target"), evidence=m.get("evidence"), remedy=m.get("remedy"))
                 for m in members])
    return item


def build(findings, checks=()):
    """Review items for a report's findings, in the shared order."""
    checks = {c["id"]: c for c in checks or ()}
    grouped, order, singles = {}, [], []
    for finding in findings:
        match = equivalence(finding)
        if match is None:
            singles.append(finding)
            continue
        rule, component = match
        key = group_key(rule, component)
        if key not in grouped:
            grouped[key] = (rule, component, [])
            order.append(key)
        grouped[key][2].append(finding)
    items = [_item(key, grouped[key][2], checks, rule=grouped[key][0], component=grouped[key][1]) for key in order]
    items += [_item(f.get("key"), [f], checks) for f in singles]
    return sorted(items, key=order_key)


def items_of(report):
    """The report's review items, derived for reports saved before grouping existed."""
    if report.get("review_items") is not None:
        return report["review_items"]
    return build(report.get("findings") or [], report.get("checks") or [])
