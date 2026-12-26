"""Versioned local policy for saved scan evidence."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from prism.scan.checks.references import ID

ALIASES = {"missing-action", "missing-script"}


def utc(value):
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.utcoffset() is None:
            raise ValueError
        return stamp.astimezone(timezone.utc)
    except (AttributeError, ValueError):
        raise ValueError("Use an ISO 8601 evaluation time or expiry with a UTC offset.") from None


def shape(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(f"Expected policy fields {', '.join(sorted(keys))}.")


def strings(*values):
    if any(not isinstance(v, str) or not v.strip() for v in values):
        raise ValueError("Policy names, versions and waiver fields must be nonempty strings.")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Repeated policy field {key}")
        result[key] = value
    return result


def check_id(rule):
    return ID if rule in ALIASES else rule.partition(":")[0]


def load(source, environment, check_ids):
    if isinstance(source, dict):
        doc = source
    else:
        with Path(source).expanduser().open("rb") as handle:
            raw = handle.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("Policy exceeds 1 MiB.")
        doc = json.loads(raw, object_pairs_hook=unique)
    shape(doc, ["format", "version", "environments", "waivers"])
    strings(doc["version"])
    if type(doc["format"]) is not int or doc["format"] != 1 or not isinstance(doc["environments"], dict):
        raise ValueError("Expected policy format 1 and an environments object.")
    if environment not in doc["environments"]:
        raise ValueError("Select an environment defined by the policy.")
    for name, config in doc["environments"].items():
        strings(name)
        if isinstance(config, dict) and "infrastructure" in config:
            from prism.infra.review import REASONS, address, named, object_id
            shape(config, ["rules", "infrastructure"])
            infra = config["infrastructure"]
            shape(infra, ["owners", "approvers"])
            shape(infra["approvers"], REASONS)
            if (not named(name) or not named(doc["version"]) or not isinstance(infra["owners"], dict)
                    or not all((address(k) or object_id(k)) and named(v) for k, v in infra["owners"].items())
                    or not all(named(v) for v in infra["approvers"].values())
                    or not isinstance(config["rules"], dict)
                    or not all("infra.review:" + rule in config["rules"] for rule in REASONS)):
                raise ValueError("Invalid infrastructure owners, environment, rules or approvers.")
        else:
            shape(config, ["rules"])
        if not isinstance(config["rules"], dict):
            raise ValueError("Expected a rules object.")
        for rule, settings in config["rules"].items():
            if rule not in ALIASES and (check_id(rule) == ID or check_id(rule) not in check_ids or not rule.partition(":")[2]):
                raise ValueError(f"Use a supported check:rule selector for {rule}.")
            shape(settings, ["version", "effect"])
            strings(settings["version"])
            if settings["effect"] not in ("BLOCK", "REVIEW"):
                raise ValueError("Rule effect must be BLOCK or REVIEW.")
    if not isinstance(doc["waivers"], list):
        raise ValueError("Expected an array of waivers.")
    for w in doc["waivers"]:
        common = {"environment", "rule", "owner", "justification", "expires"}
        if isinstance(w, dict) and "fingerprint" in w:
            shape(w, common | {"fingerprint"})
        else:
            shape(w, common | {"file", "job", "step", "reference"})
            if w["rule"] != "missing-action":
                raise ValueError("Use a finding fingerprint for this waiver.")
        strings(*w.values())
        if w["rule"].startswith("infra.review:"):
            raise ValueError("Infrastructure approval rules require a team approval.")
        utc(w["expires"])
        if w["rule"] not in doc["environments"].get(w["environment"], {}).get("rules", {}):
            raise ValueError("A waiver must name a configured environment rule.")
    return doc


def digest(doc):
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def evaluate(report, doc, env, at):
    rules = doc["environments"][env]["rules"]
    outcomes = []
    for f in report["findings"]:
        selector = f["rule"] if f["check"] == ID else f"{f['check']}:{f['rule']}"
        rule = rules.get(selector, {})
        effect = rule.get("effect", "BLOCK" if f["priority"] == "high" else "REVIEW")
        applicable = []
        for i, w in enumerate(doc["waivers"]):
            if w["rule"] != selector or w["environment"] != env:
                continue
            if "fingerprint" in w:
                matches = w["fingerprint"] == f["key"]
            else:
                matches = all(w[k] == f.get(k) for k in ("file", "job", "step", "reference"))
            if matches:
                applicable.append(dict(index=i, status="active" if at < utc(w["expires"]) else "expired"))
        waived = any(w["status"] == "active" for w in applicable)
        outcomes.append(dict(fingerprint=f["key"], selector=selector, rule_version=rule.get("version", "default-1"),
                             effect="WAIVED" if waived else effect, configured_effect=effect, waivers=applicable,
                             file=f.get("file") or f.get("target"), line=f.get("line")))
    effects = [o["effect"] for o in outcomes]
    state = report["coverage"]["state"]
    decision = ("BLOCK" if "BLOCK" in effects else "INCOMPLETE" if state != "complete" else
                "REVIEW" if "REVIEW" in effects else "PASS")
    report.update(policy=dict(document=doc, environment=env, version=doc["version"], sha256=digest(doc),
                              evaluated_at=at.isoformat(), outcomes=outcomes), decision=decision,
                  decision_rationale=(f"{env} policy {doc['version']}: {effects.count('BLOCK')} blocking, "
                                      f"{effects.count('REVIEW')} for review, {effects.count('WAIVED')} waived; "
                                      f"coverage {state}."))


def describe(report):
    policy = report.get("policy")
    if not policy:
        return []
    revision = report["project"]["revision"]
    lines = [f"Policy SHA-256 {policy['sha256']}", f"Snapshot {revision['snapshot']} | Git {revision.get('git') or 'unavailable'}",
             f"Policy {policy['environment']} / {policy['version']} at {policy['evaluated_at']} UTC",
             f"Baseline {report.get('baseline_run_id') or 'none'}"]
    for o in policy["outcomes"]:
        detail = []
        for w in o["waivers"]:
            waiver = policy["document"]["waivers"][w["index"]]
            detail.append(f"{w['status']} waiver through {waiver['expires']} ({waiver['owner']}: {waiver['justification']})")
        place = f"{o['file']}:{o['line']}" if o["line"] is not None else str(o["file"])
        lines.append(f"{o['effect']} {o['selector']}@{o['rule_version']} {place} " + " ".join(detail))
    return lines
