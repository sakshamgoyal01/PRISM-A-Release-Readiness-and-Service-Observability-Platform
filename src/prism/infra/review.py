"""Offline infra review. Only the projections built here leave a parser."""
import hashlib
import json
import os
import re
import stat
from pathlib import Path

import yaml

from prism.scan.checks import Check

ID = "infra.review"
VERSION = "1"
REASONS = {"destructive": "Destructive infrastructure change requires approval.",
           "privileged": "Privileged container requires approval."}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
TF_ADDRESS = re.compile(r"(?:module\.[\w-]+(?:\[\d+\])?\.)*(?:data\.)?[A-Za-z_][\w-]*\.[\w-]+(?:\[\d+\])?", re.ASCII)
KIND = {"Pod": "v1", "Secret": "v1", "ConfigMap": "v1", "Service": "v1",
        "Deployment": "apps/v1", "DaemonSet": "apps/v1", "StatefulSet": "apps/v1"}
ACTIONS = {("delete", "create"): "replace", ("create", "delete"): "replace", ("delete",): "delete",
           ("create",): "create", ("update",): "update", ("no-op",): "no-op", ("read",): "read"}
LIMIT = 16 * 1024 * 1024
ARN = re.compile(r"arn:aws:rds:([a-z]{2}-[a-z0-9-]+-\d):([0-9]{12}):db:([a-zA-Z][a-zA-Z0-9-]{0,62})")


def named(value):
    return isinstance(value, str) and NAME.fullmatch(value) is not None


def address(value):
    return isinstance(value, str) and len(value) <= 512 and TF_ADDRESS.fullmatch(value) is not None


def object_id(value):
    if not isinstance(value, str):
        return False
    bits = value.rsplit("/", 3)
    return (len(bits) == 4 and KIND.get(bits[1]) == bits[0] and named(bits[2]) and named(bits[3]))


def require(condition):
    if not condition:
        raise ValueError("Unsupported infrastructure input.")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def marked(mask):
    if isinstance(mask, bool):
        return mask
    if isinstance(mask, dict):
        return any(marked(v) for v in mask.values())
    if isinstance(mask, list):
        return any(marked(v) for v in mask)
    raise ValueError("Invalid value mask.")


def visible(mask, key):
    return mask is False or isinstance(mask, dict) and mask.get(key, False) is False


def terraform(raw, file, check):
    plan = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(plan, dict) and isinstance(plan.get("format_version"), str)
            and re.fullmatch(r"1\.\d+", plan["format_version"])
            and isinstance(plan.get("resource_changes"), list))
    for flag in ("errored", "complete"):
        if flag in plan and plan[flag] is not (flag == "complete"):
            check.gap(f"{file}: Terraform reported an incomplete or errored plan")
    for index, item in enumerate(plan["resource_changes"], 1):
        try:
            resource = item["address"]
            require(address(resource))
            change = item["change"]
            action = ACTIONS[tuple(change["actions"])]
            unknown = marked(change.get("after_unknown", False))
            before = change.get("before") or {}
            mask = change.get("before_sensitive", False)
            expected = {}
            if item.get("type") == "aws_db_instance" and item.get("mode") == "managed":
                for k, kind in (("arn", str), ("allocated_storage", int), ("storage_encrypted", bool)):
                    if visible(mask, k) and type(before.get(k)) is kind:
                        v = before[k]
                        if k == "arn" and not ARN.fullmatch(v) or k == "allocated_storage" and v < 0:
                            continue
                        expected[k] = v
            yield dict(resource=resource, kind="terraform", action=action, file=file, line=None, document=index,
                       unknown_values=unknown, rule="destructive" if action in ("delete", "replace") else None,
                       expected=expected)
        except (ValueError, TypeError, KeyError, AttributeError):
            check.gap(f"{file}: unsupported resource change {index}")


class ManifestLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        require(not self.check_event(yaml.AliasEvent))
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        return unique(self.construct_pairs(node, deep=deep))


def kubernetes(raw, file, check):
    loader = ManifestLoader(raw)
    number = 0
    try:
        while loader.check_node():
            node = loader.get_node()
            number += 1
            obj = loader.construct_document(node)
            if obj is None:
                continue
            try:
                kind, api, meta = obj["kind"], obj["apiVersion"], obj["metadata"]
                ns, name = meta.get("namespace", "default"), meta["name"]
                require(kind in KIND and KIND[kind] == api and named(ns) and named(name))
                risky = False
                if kind in ("Pod", "Deployment", "DaemonSet", "StatefulSet"):
                    pod = obj["spec"] if kind == "Pod" else obj["spec"]["template"]["spec"]
                    require(isinstance(pod["containers"], list) and pod["containers"])
                    for group in ("containers", "initContainers", "ephemeralContainers"):
                        containers = pod.get(group, [])
                        require(isinstance(containers, list))
                        for c in containers:
                            privileged = c.get("securityContext", {}).get("privileged", False)
                            require(type(privileged) is bool)
                            risky |= privileged
                yield dict(resource=f"{api}/{kind}/{ns}/{name}", kind="kubernetes", action="declare", file=file,
                           line=node.start_mark.line + 1, document=number, unknown_values=False,
                           rule="privileged" if risky else None, expected={})
            except (KeyError, ValueError, TypeError, AttributeError):
                check.gap(f"{file}:{node.start_mark.line + 1}: unsupported manifest object in document {number}")
    finally:
        loader.dispose()


def read_file(fd, name):
    handle = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
    with os.fdopen(handle, "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT)
    return raw


def inputs(root, single, check):
    def failed(error):
        check.gap("An input directory could not be read.")
    for base, dirs, files, fd in os.fwalk(root, onerror=failed, follow_symlinks=False):
        dirs[:] = [] if single else sorted(d for d in dirs if d not in (".git", ".terraform"))
        for directory in dirs:
            if stat.S_ISLNK(os.stat(directory, dir_fd=fd, follow_symlinks=False).st_mode):
                check.gap(f"{Path(base, directory).relative_to(root)}: linked directory skipped")
        for name in sorted(files):
            if single and name != single or Path(name).suffix.lower() not in (".json", ".yaml", ".yml"):
                continue
            path = Path(base, name).relative_to(root).as_posix()
            try:
                raw = read_file(fd, name)
            except (ValueError, OSError):
                check.gap(f"{path}: unreadable, linked or oversized input")
                raw = None
            yield path, raw


def review(root, single, environment, doc, provenance):
    check = Check(ID, "infrastructure", "Infrastructure change review", VERSION, "prism-native", VERSION)
    settings = doc["environments"][environment]["infrastructure"]
    digest = hashlib.sha256()
    resources = []
    seen = set()
    parsed = False
    total_bytes = 0
    for entry in provenance.get("skipped", []):
        if "link" in entry["reason"]:
            check.gap(f"{entry['path']}: archive link skipped")
    for index, (file, raw) in enumerate(inputs(root, single, check), 1):
        total_bytes += len(raw or b"")
        if index > 2000 or total_bytes > 256 * 1024 * 1024:
            raise ValueError("Infrastructure intake exceeds 2,000 files or 256 MiB. Select a smaller input.")
        digest.update(file.encode() + b"\0" + (hashlib.sha256(raw).digest() if raw is not None else b"unreadable"))
        if raw is None:
            continue
        try:
            parser = terraform if file.lower().endswith(".json") else kubernetes
            for item in parser(raw, file, check):
                key = item["resource"]
                if key in seen:
                    check.gap(f"{file}: duplicate resource identity")
                seen.add(key)
                rule = item["rule"]
                owner = settings["owners"].get(key)
                item.update(environment=environment, owner=owner, policy_version=doc["version"],
                            reason=REASONS.get(rule), approver=settings["approvers"].get(rule),
                            approval="pending" if rule else "not-required", drift={"state":"unknown","source":"disconnected"})
                resources.append(item)
                if rule:
                    check.finding(rule, key, key, "high", REASONS[rule], REASONS[rule],
                                  file=file, line=item["line"], severity="HIGH")
                check.target(key, "resource")
            parsed = parsed or parser is terraform
        except (ValueError, TypeError, AttributeError, yaml.YAMLError, UnicodeError, RecursionError):
            check.gap(f"{file}: malformed or unsupported input")
    if not resources and not parsed:
        check.gap("No supported resources were reviewed.")
    revision = digest.hexdigest()
    for item in resources:
        item["revision"] = revision
    return check, resources, revision


def describe(report):
    lines = []
    for r in report.get("infrastructure", []):
        at = r["file"] + (f":{r['line']}" if r["line"] else "")
        lines.append(f"{r['resource']} · {r['environment']} · {r['action']} · owner {r['owner'] or 'unknown'} · {at}")
        lines.append(f"Plan {r['revision']} · policy {r['policy_version']} · {r['approval']} "
                     f"{r['approver'] or ''} · {r['reason'] or 'No approval rule applies.'}")
        lines.append("Drift " + json.dumps(r["drift"], sort_keys=True))
    return lines
