"""PRISM application interface. The CLI and Streamlit call only these functions."""
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from prism import policy as policies
from prism.contracts.compare import compare
from prism.contracts.report import replace_report_path
from prism.scan import archive, coordinator
from prism.storage import runs


def _outside_data(path):
    data = runs.home()
    if path == data or data in path.parents or path in data.parents:
        raise ValueError("Choose a source that does not contain or sit inside PRISM's data folder.")


def _archive_id(source):
    return hashlib.sha256(f"prism.archive.v1\0{source}".encode()).hexdigest()[:16]


def _archive_identity(source, snapshot):
    return dict(id=_archive_id(source), root=str(source), checkout=dict(archive=str(source)), input=snapshot.input)


def scan(source, baseline_run_id=None, checks=None, progress=None, *, policy=None, environment=None, evaluated_at=None, snapshot=None,
         infrastructure=False, inventory_config=None, device_upload=False):
    """Scan a local folder or ZIP archive with every applicable check, compare with an optional baseline, and save."""
    path = Path(source).expanduser()
    if not path.exists():
        raise ValueError(f"{path} does not exist. Give a local folder or a .zip file.")
    path = path.resolve(strict=True)
    _outside_data(path)
    baseline = runs.read(baseline_run_id) if baseline_run_id else None
    if (policy is None) != (environment is None) or (evaluated_at and policy is None):
        raise ValueError("Select both a policy and an environment.")
    evaluation = None
    if snapshot and policy is None:
        raise ValueError("Snapshot pinning requires an environment policy.")
    infrastructure = infrastructure or path.is_file() and path.suffix.lower() in (".json", ".yaml", ".yml")
    if infrastructure:
        if policy is None or environment is None:
            raise ValueError("Select an infrastructure policy and environment.")
        if checks and list(checks) != ["infra.review"]:
            raise ValueError("Infrastructure review has a dedicated check scope.")
        doc = policies.load(policy, environment, (*coordinator.CHECK_IDS, "infra.review"))
        if "infrastructure" not in doc["environments"][environment]:
            raise ValueError("The selected environment needs infrastructure owners and approvers.")
        if set(doc["environments"][environment]["rules"]) != {"infra.review:destructive", "infra.review:privileged"}:
            raise ValueError("Select an environment dedicated to the two supported infrastructure review rules.")
        at = policies.utc(evaluated_at) if evaluated_at else datetime.now(timezone.utc)
        evaluation = (doc, environment, at)
        if path.is_dir() or path.suffix.lower() in (".json", ".yaml", ".yml"):
            report = coordinator.collect_infrastructure(path, environment, doc, inventory_config=inventory_config)
        elif archive.is_archive(path):
            with archive.extract(path) as extracted:
                report = coordinator.collect_infrastructure(extracted.root, environment, doc, _archive_identity(path, extracted),
                                                            inventory_config=inventory_config)
        else:
            raise ValueError("Select a JSON plan, YAML manifest, folder or ZIP.")
        return _finish(report, baseline, baseline_run_id, path, set(), evaluation, snapshot, device_upload)
    if inventory_config:
        raise ValueError("An inventory connection requires infrastructure review.")
    if policy is not None:
        doc = policies.load(policy, environment, coordinator.CHECK_IDS)
        at = policies.utc(evaluated_at) if evaluated_at is not None else datetime.now(timezone.utc)
        checks = coordinator.selection(checks) + ["gha.references"]
        policy_checks = [policies.check_id(rule) for rule in doc["environments"][environment]["rules"]]
        if "pipelines.trial" in policy_checks and "pipelines.trial" not in checks:
            raise ValueError("Select local CI trial explicitly before applying this policy.")
        checks += policy_checks
        evaluation = (doc, environment, at)
    if path.is_dir():
        report, matches = coordinator.collect(path, checks=checks, progress=progress)
        return _finish(report, baseline, baseline_run_id, path, matches, evaluation, snapshot, device_upload)
    if not archive.is_archive(path):
        raise ValueError(f"{path} is neither a folder nor a ZIP archive.")
    with archive.extract(path) as extracted_input:
        report, matches = coordinator.collect(extracted_input.root, checks=checks, progress=progress,
                                  identity=_archive_identity(path, extracted_input),
                                  archive_executables=extracted_input.executables)
        for extracted in {str(extracted_input.root.resolve()), str(extracted_input.root)}:
            report = replace_report_path(report, extracted, f"{path}!")
        return _finish(report, baseline, baseline_run_id, extracted_input.root, matches, evaluation, snapshot, device_upload)


def _finish(report, baseline, baseline_run_id, snapshot_root, matches, evaluation, requested_snapshot, device_upload=False):
    if device_upload:
        report["project"]["input"]["device_upload"] = True
    if requested_snapshot and requested_snapshot != report["project"]["revision"]["snapshot"]:
        raise ValueError("Scanned snapshot differs from the selected digest. No run saved.")
    if evaluation:
        policies.evaluate(report, *evaluation)
    prior = (baseline or {}).get("project", {})
    prior_input = prior.get("input") or {}
    source = report["project"]["input"]
    if prior_input.get("path_redacted") and prior.get("id") == report["project"]["id"]:
        # The match can disappear after a fix or scanner loss. Keep the locator private.
        if source["kind"] == "zip":
            report = replace_report_path(report, source["path"], prior_input["path"])
            source = report["project"]["input"]
            source["path_redacted"] = True
            if prior_input.get("source_parent"):
                source["source_parent"] = prior_input["source_parent"]
    if any(match in source["path"] for match in matches):
        source["path_redacted"] = True
        parent = str(Path(source["path"]).parent)
        if source["kind"] == "zip" and not any(match in parent for match in matches):
            source["source_parent"] = parent
    report.update(run_id=uuid4().hex, created=datetime.now(timezone.utc).isoformat(),
                  baseline_run_id=baseline_run_id, comparison=None)
    if baseline is not None:
        # Compare using the same redacted identifiers as the stored baseline.
        report = coordinator.redact(report, matches)
        report["comparison"] = compare(baseline, report, current_root=snapshot_root)
    report = coordinator.redact(report, matches)
    runs.save(report)
    return report


def rerun(run_id, progress=None, *, evaluated_at=None):
    """Scan the same folder or archive again with the same checks and compare against the given run."""
    baseline = runs.read(run_id)
    root = baseline["project"].get("root")
    if not root:
        raise ValueError("This run was written by an earlier PRISM format and has no project to rerun.")
    source = (baseline["project"].get("input") or {}).get("path") or root
    provenance = baseline["project"].get("input") or {}
    if provenance.get("path_redacted"):
        parent = provenance.get("source_parent")
        source = next((p for p in Path(parent).iterdir() if _archive_id(p) == baseline["project"]["id"]),
                      None) if parent and Path(parent).is_dir() else None
        if source is None or not source.is_file() or source.is_symlink():
            raise ValueError(f"The original input path for {run_id} was redacted and could not be reopened. "
                             "Scan the current input explicitly. The baseline is preserved.")
    if not Path(source).exists():
        kind = "archive" if (baseline["project"].get("input") or {}).get("kind") == "zip" else "folder"
        raise ValueError(f"The {kind} scanned by run {run_id} is no longer available at {source}. Restore it, or "
                         f"scan the current copy with `prism scan PATH --baseline {run_id}`. Run {run_id} is unchanged.")
    checks = baseline.get("scope", {}).get("selection") or None
    saved = baseline.get("policy") or {}
    if saved and policies.digest(saved["document"]) != saved["sha256"]:
        raise ValueError("The saved policy was redacted or changed. Scan with the original policy and baseline ID.")
    return scan(source, baseline_run_id=run_id, checks=checks, progress=progress, policy=saved.get("document"),
                environment=saved.get("environment"), evaluated_at=evaluated_at, infrastructure="infrastructure" in baseline)


def compare_runs(baseline_run_id, rerun_run_id):
    current = runs.read(rerun_run_id)
    if current.get("baseline_run_id") == baseline_run_id and current.get("comparison"):
        return current["comparison"]
    return compare(runs.read(baseline_run_id), current)


read = runs.read
list_runs = runs.list_runs
