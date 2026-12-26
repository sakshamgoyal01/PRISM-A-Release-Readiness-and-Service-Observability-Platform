"""The allowlisted infrastructure portion of a team preview."""
import hashlib
import json
import re
from datetime import datetime

from .review import ACTIONS, ARN, REASONS, address, named, object_id, require

FIELDS = ("resource", "kind", "action", "owner", "reason", "approver", "approval", "unknown_values", "drift")


def projection(report):
    return dict(revision=report["project"]["revision"]["snapshot"], environment=report["policy"]["environment"],
                policy_version=report["policy"]["version"],
                resources=[{key: item[key] for key in FIELDS} for item in report["infrastructure"]])


def validate_drift(drift):
    require(isinstance(drift, dict))
    if drift in ({"source": "disconnected", "state": "unknown"},
                 {"source": "configuration-unavailable", "state": "unknown"}):
        return
    require(set(drift) == {"source", "scope", "observed_at", "coverage", "state", "expected", "observed"})
    require(drift["source"] in ("aws-rds", "aws-rds-fixture") and ARN.fullmatch(drift["scope"]))
    stamp = drift["observed_at"]
    if stamp is not None:
        require(isinstance(stamp, str) and len(stamp) <= 40 and re.fullmatch(r"[0-9T:.+Z-]+", stamp)
                and datetime.fromisoformat(stamp).utcoffset() is not None)
    for data in (drift["expected"], drift["observed"]):
        require(isinstance(data, dict) and set(data) <= {"allocated_storage", "storage_encrypted"})
        if "allocated_storage" in data:
            require(type(data["allocated_storage"]) is int and data["allocated_storage"] >= 0)
        if "storage_encrypted" in data:
            require(type(data["storage_encrypted"]) is bool)
    require(drift["coverage"] in ("complete", "partial", "unavailable", "out-of-scope"))
    if drift["coverage"] == "complete":
        require(stamp and len(drift["expected"]) == len(drift["observed"]) == 2)
        require(drift["state"] == ("match" if drift["expected"] == drift["observed"] else "different"))
    else:
        require(drift["state"] == "unknown")


def validate(data, snapshot):
    require(isinstance(data, dict) and set(data) == {"revision", "policy_version", "environment", "resources"})
    require(data["revision"] == snapshot and isinstance(snapshot, str) and re.fullmatch("[0-9a-f]{64}", snapshot))
    require(named(data["environment"]) and named(data["policy_version"]))
    require(isinstance(data["resources"], list) and len(data["resources"]) <= 500)
    for item in data["resources"]:
        require(isinstance(item, dict) and set(item) == set(FIELDS))
        if item["kind"] == "terraform":
            require(address(item["resource"]) and item["action"] in ACTIONS.values())
            rule = "destructive" if item["action"] in ("delete", "replace") else None
        else:
            require(item["kind"] == "kubernetes" and object_id(item["resource"]) and item["action"] == "declare")
            rule = "privileged" if item["reason"] is not None else None
        require(item["reason"] == REASONS.get(rule))
        require(item["owner"] is None or named(item["owner"]))
        require(type(item["unknown_values"]) is bool)
        if rule:
            require(item["approval"] == "pending" and named(item["approver"]))
        else:
            require(item["approval"] == "not-required" and item["approver"] is None)
        validate_drift(item["drift"])


def changes(body):
    data = body.get("infrastructure")
    if data:
        for index, item in enumerate(data["resources"]):
            binding = [body["workspace"], body["project"], body["source_run"], body["policy_digest"],
                       data["environment"], data["revision"], index, item]
            key = hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            yield key, item
