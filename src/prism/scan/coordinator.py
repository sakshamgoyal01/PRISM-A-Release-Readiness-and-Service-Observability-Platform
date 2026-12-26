"""The repository-wide scan coordinator used by the CLI and Streamlit.

Given only a directory, it discovers what the repository contains and runs the
applicable checks in a fixed order: application code (SAST, secrets,
dependencies), containers (configuration, images), runtime (passive analysis
of authorized test services), then CI/CD pipelines. One unavailable tool or a
failing adapter is recorded against its own check; the other checks still run.
"""
import json
from pathlib import Path

from prism import __version__
from prism.blackbox import repository, rules
from prism.contracts import groups
from prism.contracts.report import RUNTIME_NOTE, SCHEMA, checks_coverage, decide
from prism.scan import config as project_config
from prism.scan import inventory as inv
from prism.scan import tools
from prism.scan.checks import Check
from prism.scan.checks import containers, dependencies, pipelines, runtime, sast, secrets, references, trial

CHECKS_ENV = "PRISM_CHECKS"
ORDER = (
    ("code.sast", "code", sast.VERSION),
    ("code.secrets", "code", secrets.VERSION),
    ("code.dependencies", "code", dependencies.VERSION),
    ("containers.config", "containers", containers.CONFIG_VERSION),
    ("containers.images", "containers", containers.IMAGES_VERSION),
    ("runtime.passive", "runtime", runtime.VERSION),
    (rules.CHECK, "pipelines", rules.CHECK_VERSION),
    ("pipelines.taudit", "pipelines", pipelines.TAUDIT_VERSION),
)
DEFAULT_CHECKS = tuple(c[0] for c in ORDER)
ORDER += ((references.ID, "pipelines", references.VERSION), (trial.ID, "pipelines", trial.VERSION))
CHECK_IDS = tuple(c[0] for c in ORDER)
_PRIORITY_ORDER = {"high": 0, "medium": 1, "low": 2}
REDACTED = "[REDACTED]"


def selection(checks=None):
    import os
    requested = checks if checks is not None else [c for c in os.getenv(CHECKS_ENV, "").split(",") if c.strip()]
    requested = [c.strip() for c in requested] or list(DEFAULT_CHECKS)
    unknown = sorted(set(requested) - set(CHECK_IDS))
    if unknown:
        raise ValueError(f"Unknown check(s): {', '.join(unknown)}. Available: {', '.join(CHECK_IDS)}.")
    return [c for c in CHECK_IDS if c in requested]


def _scrub(value, secrets_found):
    if isinstance(value, str):
        for secret in secrets_found:
            if secret in value:
                value = value.replace(secret, REDACTED)
        return value
    if isinstance(value, list):
        return [_scrub(v, secrets_found) for v in value]
    if isinstance(value, dict):
        return {_scrub(k, secrets_found): _scrub(v, secrets_found) for k, v in value.items()}
    return value


def scan(folder, checks=None, progress=None, identity=None):
    report, matches = collect(folder, checks, progress, identity)
    return redact(report, matches)


def redact(report, matches):
    if not matches:
        return report
    report = _scrub(report, sorted(matches, key=len, reverse=True))
    encoded = json.dumps(report, ensure_ascii=False)
    if any(s in encoded for s in matches):
        raise ValueError("A detected value survived redaction. The report could not be saved.")
    return report


def collect(folder, checks=None, progress=None, identity=None, archive_executables=None):
    """Scan one local repository. Returns a report body without run identity; nothing is written.

    `identity` (id, root, checkout, input) describes a project whose files were extracted from an archive;
    by default the folder itself is the project.
    """
    root = Path(folder).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"{root} is not a directory.")
    selected = selection(checks)
    config = project_config.load(root)
    proof = inv.TreeProof() if references.ID in selected else None
    inventory, snapshot = inv.discover(root, config, full=proof is not None, proof=proof, archive_executables=archive_executables)
    git_state, head, git_reason = repository.git_state(root)
    if identity is None:
        checkout = repository.checkout_identity(root)
        identity = dict(id=repository.project_id(checkout), root=str(root), checkout=checkout,
                        input=dict(kind="folder", path=str(root)))
    project = dict(identity, revision=dict(git=head, git_state=git_state, git_reason=git_reason, snapshot=snapshot))
    results, secret_values, resolutions = [], set(), []
    native_coverage = dict(files=[], gaps=[])
    for check_id, stage, version in ORDER:
        if check_id not in selected:
            continue
        if progress:
            progress(check_id)
        try:
            if check_id == "code.sast":
                check = sast.run(root, inventory)
            elif check_id == "code.secrets":
                check, secret_values = secrets.run(root, inventory)
            elif check_id == "code.dependencies":
                check = dependencies.run(root, inventory)
            elif check_id == "containers.config":
                check = containers.run_config(root, inventory)
            elif check_id == "containers.images":
                check = containers.run_images(root, inventory, config.platform)
            elif check_id == "runtime.passive":
                check = runtime.run(root, inventory, config, project["id"])
            elif check_id == rules.CHECK:
                check, native_coverage, resolutions, _ = pipelines.run_native(root, inventory)
            elif check_id == trial.ID:
                check = trial.run(root, inventory)
            elif check_id == references.ID:
                check = references.run(root, inventory, identity["input"])
            else:
                check = pipelines.run_taudit(root, inventory)
        except Exception as error:  # an adapter defect must not stop the remaining checks
            check = Check(check_id, stage, check_id, version, "prism")
            check.fail("failed", f"PRISM adapter error: {type(error).__name__}: {str(error)[:300]}")
        results.append(check)
    findings = [f for c in results for f in c.findings]
    findings.sort(key=lambda f: (_PRIORITY_ORDER.get(f["priority"], 3), CHECK_IDS.index(f["check"]),
                                 f.get("file") or f.get("target") or "", f.get("line") or 0, f["rule"]))
    checks_out = [c.finish() for c in results]
    gaps, incomplete = [], []
    if inventory["gaps"]:
        incomplete.append("discovery")
        gaps.extend(f"discovery: {g}" for g in inventory["gaps"])
    for check in checks_out:
        if check["outcome"] != "incomplete":
            continue
        incomplete.append(check["id"])
        if check["reason"]:
            gaps.append(f"{check['id']}: {check['reason']}")
        gaps.extend(f"{check['id']}: {g}" for g in check["gaps"])
    state = checks_coverage(checks_out)
    if inventory["gaps"] and state == "complete":
        state = "partial"
    coverage = dict(state=state, files=native_coverage["files"], gaps=gaps, incomplete_checks=incomplete)
    decision, rationale = decide(findings, coverage)
    tool_info = {}
    for check in checks_out:
        if check["tool"] in tools.TOOLS and (check["tool_version"] or check["tool"] not in tool_info):
            tool_info[check["tool"]] = dict(version=check["tool_version"], license=tools.TOOLS[check["tool"]].license)
    report = dict(
        schema=SCHEMA,
        scanner=dict(name="prism", version=__version__, checks={c[0]: c[2] for c in ORDER if c[0] in selected},
                     rules={rule: meta["version"] for rule, meta in rules.RULES.items()}, tools=tool_info),
        project=project, scope=dict(checks=[f"{c[0]}@{c[2]}" for c in ORDER if c[0] in selected], selection=selected,
                                    include=["**"]),
        inventory=inventory, checks=checks_out, decision=decision, decision_rationale=rationale, coverage=coverage,
        resolutions=resolutions, findings=findings, review_items=groups.build(findings, checks_out),
        grouping=groups.describe(),
        notes=([RUNTIME_NOTE] if any(c["id"] == rules.CHECK and c["outcome"] != "not-applicable" for c in checks_out)
               else []) + list(inventory["notes"]))
    if references.ID in selected:
        end_proof = inv.TreeProof()
        _, exclusions, unreadable, links, truncated, end_snapshot = inv.walk(
            root, config.exclude, full=True, proof=end_proof, archive_executables=archive_executables)
        if proof.digest() != end_proof.digest():
            raise ValueError("The source file modes or contents changed during scanning.")
        if not (links or unreadable or truncated or any(x["path"] != ".git" for x in exclusions)
                or project["input"].get("skipped")):
            project["revision"]["tree_proof"] = proof.digest()
        if (end_snapshot != snapshot or exclusions != inventory["excluded"] or unreadable != inventory["unreadable"]
                or links != inventory["links"] or repository.git_state(root) != (git_state, head, git_reason)):
            raise ValueError("The source changed during scanning. Retry with a stable snapshot.")
    return report, {s for s in secret_values if s}


def collect_infrastructure(path, environment, doc, identity=None, inventory_config=None):
    """Dedicated intake keeps raw infrastructure documents out of generic scanners and inventories."""
    from prism.infra.review import ID, VERSION, review

    single = path.name if path.is_file() else None
    root = path.parent if single else path
    if identity is None:
        checkout = repository.checkout_identity(root)
        identity = dict(id=repository.project_id(checkout), root=str(path), checkout=checkout,
                        input=dict(kind="file" if single else "folder", path=str(path)))
    check, resources, revision = review(root, single, environment, doc, identity["input"])
    if inventory_config:
        from prism.infra.rds import observe
        observe(resources, check, inventory_config)
    git_state, head, git_reason = repository.git_state(root)
    project = dict(identity, revision=dict(snapshot=revision, git=head, git_state=git_state, git_reason=git_reason))
    finished = [check.finish()]
    coverage = dict(state=checks_coverage(finished), files=[], gaps=list(check.gaps),
                    incomplete_checks=[ID] if check.gaps else [])
    return dict(schema=SCHEMA, project=project, scanner=dict(name="prism", version=__version__,
                checks={ID: VERSION}, rules={}, tools={}), scope=dict(checks=[f"{ID}@{VERSION}"], selection=[ID]),
                inventory=None, infrastructure=resources, checks=finished, coverage=coverage,
                resolutions=[], findings=check.findings, review_items=groups.build(check.findings, finished),
                grouping=groups.describe(), notes=[])
