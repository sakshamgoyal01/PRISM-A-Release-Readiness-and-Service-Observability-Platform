"""Static local references in root GitHub Actions workflows. No shell evaluation."""
import hashlib
import json
import os
import re
import stat
from pathlib import PurePosixPath

import yaml

from prism.blackbox.gha import Unsupported, _mapping
from prism.scan.checks import Check

ID = "gha.references"
VERSION = "2"
PATH = re.compile(r"[A-Za-z0-9_./-]+")
SCRIPT = re.compile(r"(?:(?:bash|sh|python|python3) +([\w./-]+)|(\./[\w./-]+))")
LIMIT = 2 * 1024 * 1024


def fields(node, label):
    return {k: v for k, (_, v) in _mapping(node, label).items()}


def scalar(node):
    return node.value if isinstance(node, yaml.ScalarNode) and node.tag.endswith(":str") else ""


def inspect_path(root, relative, skipped, read=False):
    path = PurePosixPath(relative)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError("path outside supported snapshot scope")
    # Traverse using directory descriptors so even a replaced parent cannot redirect a read.
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i, part in enumerate(path.parts):
            if "/".join(path.parts[:i+1]) in skipped or part == ".git":
                raise ValueError("excluded path or symbolic link")
            # A successful OS lookup can be a case-folded alias. Require the exact
            # entry in this parent before using its descriptor for the next lookup.
            with os.scandir(directory) as entries:
                if not any(entry.name == part for entry in entries):
                    raise FileNotFoundError(part)
            info = os.stat(part, dir_fd=directory, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                raise ValueError("symbolic link was not followed")
            if i < len(path.parts) - 1:
                child = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=directory)
                os.close(directory)
                directory = child
            else:
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("target is not a regular file")
                with os.fdopen(os.open(part, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory), "rb") as f:
                    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                        raise ValueError("target changed during scan")
                    if read:
                        data = f.read(LIMIT + 1)
                        if len(data) > LIMIT:
                            raise ValueError("workflow exceeds 2 MiB")
                        return data.decode("utf-8-sig")
                    return
    finally:
        os.close(directory)


def working_dir(mapping, inherited):
    if "defaults" in mapping:
        defaults = fields(mapping["defaults"], "defaults")
        if "run" in defaults:
            run = fields(defaults["run"], "defaults.run")
            if "working-directory" in run:
                return scalar(run["working-directory"])
    return inherited


def examine(check, root, skipped, file, job, step, identity, kind, node, base):
    line = node.start_mark.line + 1
    value = scalar(node).strip()
    ref = value
    if kind == "script":
        match = SCRIPT.fullmatch(value)
        ref = next((v for v in match.groups() if v), "") if match else ""
    record = dict(file=file, job=job, step=step, step_id=identity, kind=kind, line=line,
                  reference=ref if ref and PATH.fullmatch(ref) else None)
    if not record["reference"]:
        record["expression_sha256"] = hashlib.sha256(value.encode()).hexdigest()
    check.scope["references"].append(record)
    try:
        if (kind == "action" and not ref.startswith("./")) or not ref or not PATH.fullmatch(ref) or not base or not PATH.fullmatch(base) or ref.startswith("-"):
            raise ValueError("dynamic or unsupported reference or working-directory")
        if PurePosixPath(ref).is_absolute() or PurePosixPath(base).is_absolute():
            raise ValueError("absolute path outside supported scope")
        target = PurePosixPath(base) / ref
        candidates = [target / f"action.{ext}" for ext in ("yml", "yaml")] if kind == "action" else [target]
        record["target"] = str(target)
        for candidate in candidates:
            try:
                inspect_path(root, candidate, skipped)
            except FileNotFoundError:
                continue
            record.update(state="present", reason=f"found {candidate}")
            return
        rule = f"missing-{kind}"
        reason = f"No {'action definition in' if kind == 'action' else 'script at'} {target}"
        record.update(state="missing", reason=reason)
        anchor = json.dumps([job, step, ref, str(target)])
        check.finding(rule, file, anchor, "high", f"Missing local {kind}", reason, file=file, line=line,
                      severity="HIGH", job=job, step=step, step_id=identity, reference=ref, reference_target=str(target))
    except (OSError, ValueError) as e:
        reason = e.strerror if isinstance(e, OSError) else str(e)
        record.update(state="unresolved", reason=reason)
        check.gap(f"{file}:{line} {job}/{step}: {reason}")


def workflow(check, root, file, skipped):
    doc = fields(yaml.compose(inspect_path(root, file, skipped, read=True)), "workflow")
    base = working_dir(doc, ".")
    jobs = fields(doc.get("jobs"), "jobs")
    if not jobs:
        check.gap(f"{file}: empty jobs mapping")
    for job, node in jobs.items():
        config = fields(node, "job")
        steps = config.get("steps")
        if not isinstance(steps, yaml.SequenceNode):
            check.gap(f"{file} job {job}: reusable workflow or unsupported steps")
            continue
        job_base = working_dir(config, base)
        parsed = [fields(item, "step") for item in steps.value]
        ids = [scalar(item["id"]) for item in parsed if "id" in item]
        if len(set(ids)) != len(ids) or any(not re.fullmatch(r"[A-Za-z_][\w-]*", i) for i in ids):
            check.gap(f"{file} job {job}: ambiguous or unsupported step IDs")
            continue
        for index, item in enumerate(parsed, 1):
            identity = scalar(item.get("id")) or None
            step = identity or f"#{index}"
            if "uses" in item:
                value = scalar(item["uses"])
                if re.fullmatch(r"[\w.-]+/[\w./-]+@[\w./-]+", value) and not value.startswith("."):
                    continue
                examine(check, root, skipped, file, job, step, identity, "action", item["uses"], ".")
            elif "run" in item:
                directory = scalar(item["working-directory"]) if "working-directory" in item else job_base
                examine(check, root, skipped, file, job, step, identity, "script", item["run"], directory)
            else:
                check.gap(f"{file} job {job} step {step}: no supported invocation")


def run(root, inventory, provenance):
    check = Check(ID, "pipelines", "Local workflow references", VERSION, "prism-native", VERSION)
    check.scope["references"] = []
    skipped = set(inventory["links"]) | {x["path"] for x in inventory["excluded"] + provenance.get("skipped", [])}
    for path in sorted(skipped):
        if path in (".github", ".github/workflows") or re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path):
            check.gap(f"{path}: excluded or linked workflow input")
    for ci in inventory["ci"]:
        file = ci["path"]
        if not re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", file):
            continue
        try:
            workflow(check, root, file, skipped)
            check.target(file, "workflow")
        except (OSError, UnicodeError, ValueError, yaml.YAMLError, Unsupported, AttributeError, RecursionError) as e:
            check.target(file, "workflow", "failed", f"unreadable or unsupported workflow ({type(e).__name__})")
    if not check.targets and not check.gaps:
        check.fail("not-applicable", "no root GitHub Actions workflows inventoried")
    return check
