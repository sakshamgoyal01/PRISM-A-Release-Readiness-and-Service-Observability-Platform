"""Explicit, single-ARN Amazon RDS inventory. Compare to known pre-change values."""
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .review import ARN, named, unique


def configuration(path):
    try:
        with Path(path).expanduser().open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError
        config = json.loads(raw, object_pairs_hook=unique)
        mode = config["mode"]
        common = {"mode", "account", "region", "resource"}
        if mode == "fixture":
            if set(config) != common | {"response"}:
                raise ValueError
        elif mode == "aws-rds":
            if set(config) != common | {"profile"} or not named(config["profile"]):
                raise ValueError
        else:
            raise ValueError
        scope = f"arn:aws:rds:{config['region']}:{config['account']}:db:{config['resource']}"
        if not ARN.fullmatch(scope):
            raise ValueError
        return config, scope
    except (ValueError, OSError, KeyError, TypeError, RecursionError):
        raise ValueError("Invalid inventory configuration. Supply one authorized RDS account, region and DB identifier.") from None


def fetch(config, scope):
    if config["mode"] == "fixture":
        return config["response"]
    projection = "{DBInstances:DBInstances[].{DBInstanceArn:DBInstanceArn,AllocatedStorage:AllocatedStorage,StorageEncrypted:StorageEncrypted},Marker:Marker}"
    command = ["aws", "rds", "describe-db-instances", "--db-instance-identifier", scope, "--region", config["region"],
               "--profile", config["profile"], "--no-paginate", "--no-cli-pager", "--output", "json", "--query", projection]
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=25,
                            cwd="/", env={**os.environ, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
                                          "AWS_EC2_METADATA_DISABLED": "true", "AWS_CLI_AUTO_PROMPT": "off"})
    data = json.loads(result.stdout)
    return dict(DBInstances=data["DBInstances"], complete=not data.get("Marker"),
                observed_at=datetime.now(timezone.utc).isoformat())


def timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
        return stamp.astimezone(timezone.utc).isoformat() if stamp.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def observe(resources, check, path):
    try:
        config, scope = configuration(path)
    except ValueError:
        check.gap("Inventory: configuration unavailable or invalid; no provider request made.")
        for r in resources:
            r["drift"] = {"state": "unknown", "source": "configuration-unavailable"}
        return
    source = "aws-rds-fixture" if config["mode"] == "fixture" else "aws-rds"
    matching = [r for r in resources if r["expected"].get("arn") == scope]
    for r in resources:
        r["drift"] = dict(source=source, scope=scope, observed_at=None, coverage="out-of-scope",
                          state="unknown", expected={}, observed={})
    if not matching:
        check.gap("Inventory: no reviewable pre-change resource matched the configured ARN.")
        return
    try:
        data = fetch(config, scope)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        data = None
    stamp = timestamp(data.get("observed_at")) if isinstance(data, dict) else None
    rows = data.get("DBInstances") if isinstance(data, dict) else None
    row = rows[0] if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict) else {}
    identity_matches = row.get("DBInstanceArn") == scope
    for r in matching:
        d = r["drift"]
        expected = {k: v for k, v in r["expected"].items() if k != "arn"}
        d.update(observed_at=stamp, expected=expected, coverage="partial" if data is not None else "unavailable")
        if identity_matches and stamp:
            for key, field, kind in (("allocated_storage","AllocatedStorage",int), ("storage_encrypted","StorageEncrypted",bool)):
                v = row.get(field)
                if key in expected and type(v) is kind and (kind != int or v >= 0):
                    d["observed"][key] = v
            if data.get("complete") is True and not data.get("Marker") and len(d["observed"]) == 2:
                d.update(coverage="complete", state="match" if d["observed"] == expected else "different")
        if d["state"] == "unknown":
            check.gap(f"Inventory: {r['resource']} lacks a complete comparable pre-change observation.")
