"""Explicit, single-finding projection from the historical-safe reader."""
import re
from pathlib import PurePosixPath

from prism import findings
from prism.blackbox.rules import RULES
from prism.scan.checks.sast import rule_catalog

ACTIONS = {
    "gha.permissions":"Set the affected job's permissions explicitly to the least access its steps require.",
    "gha.references":"Correct the workflow reference or restore the referenced action or script at its exact path.",
    "code.secrets":"Rotate the exposed credential and remove the matched value from the source.",
    "code.sast":"Correct the code at the reported location according to the named static analysis rule.",
    "code.dependencies":"Upgrade the affected dependency and regenerate the pinned dependency evidence.",
    "containers.images":"Update the affected package or base image, rebuild, and scan the resulting image.",
    "containers.config":"Correct the container configuration at the reported declaration.",
    "runtime.passive":"Correct the affected service configuration and capture fresh authorized runtime evidence.",
    "pipelines.taudit":"Review and correct the named pipeline rule at the reported declaration.",
    "pipelines.trial":"Correct the failing workflow step and rerun the supported job trial.",
}
def correction(check,rule):
    if check=="gha.permissions":
        return RULES.get(rule,{}).get("remedy") or ACTIONS[check]
    if check=="code.sast":
        return rule_catalog().get(rule,{}).get("remedy") or ACTIONS[check]
    return ACTIONS[check]


def safe_path(value):
    if not isinstance(value,str) or not value or len(value)>300 or not re.fullmatch(r"[A-Za-z0-9_. /@+-]+",value):
        return None
    path=PurePosixPath(value)
    return value if not path.is_absolute() and ".." not in path.parts and str(path)==value else None


def project(report,key,owner):
    entry=next((e for e in findings.items(report) if e.get("key")==key),None)
    if entry is None or findings.check_of(entry) not in ACTIONS:
        raise ValueError("This finding has no supported handoff.")
    check=findings.check_of(entry)
    result=dict(key=key, check=check, rule=entry["rule"], file=safe_path(entry.get("file")), line=entry.get("line"),
                owner=owner or None, correction=correction(check,entry["rule"]))
    for name in ("package","installed","fixed","image","job"):
        value=entry.get(name)
        result[name]=value if isinstance(value,str) and re.fullmatch(r"[a-zA-Z0-9._@:/+, -]{1,180}",value) and not value.startswith("/") else None
    result["package_target"]=safe_path(entry.get("package_target"))
    layer=entry.get("package_layer")
    result["package_layer"]=layer if isinstance(layer,str) and re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}",layer) else None
    validate(result)
    return result


def validate(d):
    keys={"key","check","rule","file","line","owner","correction","package","installed","fixed","image","job","package_layer","package_target"}
    if not isinstance(d,dict) or set(d)!=keys or d["check"] not in ACTIONS or d["correction"]!=correction(d["check"],d["rule"]):
        raise ValueError("Unsupported finding handoff.")
    if not re.fullmatch(r"[0-9a-f]{16,64}",d["key"]) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,160}",d["rule"]):
        raise ValueError("Invalid finding identity.")
    if d["package_layer"] is not None and not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}",d["package_layer"]):
        raise ValueError("Invalid package layer.")
    if any(d[k] is not None and not safe_path(d[k]) for k in ("file","package_target")):
        raise ValueError("Use a project-relative finding location.")
    if d["line"] is not None and (type(d["line"])!=int or d["line"]<1):
        raise ValueError("Invalid source line.")
    for name in ("package","installed","fixed","image","job"):
        if d[name] is not None and (not re.fullmatch(r"[a-zA-Z0-9._@:/+, -]{1,180}",d[name]) or d[name].startswith("/")):
            raise ValueError("Invalid handoff component.")
    if d["owner"] is not None:
        from .payload import identifier
        identifier(d["owner"])
