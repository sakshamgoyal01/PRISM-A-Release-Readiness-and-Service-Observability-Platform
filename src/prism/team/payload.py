"""Local-only projection. Never copy free text, paths, findings or triage exports."""
import hashlib
import json
import re
from datetime import datetime
from urllib.parse import urlsplit

from prism import service
from prism.scan.coordinator import CHECK_IDS


def encoded(value):
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True).encode("ascii")


def origin(url):
    parts = urlsplit(url)
    if (parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password
            or parts.path not in {"", "/"} or parts.query or parts.fragment
            or (parts.scheme == "http" and parts.hostname not in {"localhost", "127.0.0.1", "::1"})):
        raise ValueError("Enter an HTTPS team origin or a loopback HTTP origin.")
    return f"{parts.scheme}://{parts.netloc}"


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", value):
        raise ValueError("Invalid destination or actor identifier.")
    return value


def repository(value):
    if not isinstance(value, str) or len(value.split("/")) != 2:
        raise ValueError("Use owner/repository.")
    return "/".join(identifier(p) for p in value.split("/"))


def rationale(data):
    counts = data["effects"]
    return (f"{data['decision']} with {data['coverage']} coverage. "
            f"{counts['BLOCK']} blocking, {counts['REVIEW']} for review, {counts['WAIVED']} waived "
            f"under the evaluated policy." if data["policy_digest"] else
            f"Local scanner decision {data['decision']} with {data['coverage']} coverage.")


def preview(run_id, workspace, project, repo, *, finding=None, owner=None):
    report = service.read(run_id)
    local = report["project"]
    rev = local.get("revision") or {}
    policy = report.get("policy") or {}
    effects = [o["effect"] for o in policy.get("outcomes", [])]
    data = dict(format=1, workspace=workspace, project=project, repository=repo, local_project=local.get("id"),
                source_run=run_id, created=report["created"], revision=rev.get("git"), snapshot=rev.get("snapshot"),
                policy_digest=policy.get("sha256"), decision=report["decision"], coverage=report["coverage"]["state"],
                gaps=len(report["coverage"]["gaps"]), items=len(report["review_items"]),
                effects={effect: effects.count(effect) for effect in ("BLOCK", "REVIEW", "WAIVED")},
                checks=[dict(check=c["id"], outcome=c["outcome"], observations=c["finding_count"])
                        for c in report.get("checks", []) if c["id"] in (*CHECK_IDS, "infra.review")],
                tree_proof=rev.get("tree_proof") if policy else None)
    if "infrastructure" in report:
        from prism.infra.shared import projection
        data.update(format=2, infrastructure=projection(report))
    data["rationale"] = rationale(data)
    validate(data)
    if finding:
        from .handoff import project as selected_finding
        return encoded({"summary":data,"handoff":selected_finding(report,finding,owner)})
    return encoded(data)


def validate(d):
    keys = {"format","workspace","project","repository","local_project","source_run","created","revision","snapshot",
            "policy_digest","decision","coverage","gaps","items","effects","checks","tree_proof","rationale"}
    if isinstance(d, dict) and d.get("format") == 2:
        from prism.infra.shared import validate as validate_infrastructure
        keys.add("infrastructure")
        validate_infrastructure(d.get("infrastructure"), d.get("snapshot"))
        if not d.get("policy_digest"):
            raise ValueError("A shared infrastructure review needs its policy digest.")
    if not isinstance(d, dict) or set(d) != keys or type(d["format"]) != int or d["format"] not in (1, 2):
        raise ValueError("Unsupported shared payload.")
    identifier(d["workspace"])
    identifier(d["project"])
    repository(d["repository"])
    for field, sizes in (("source_run", (32,)), ("revision",(40,64)), ("snapshot",(64,)),
                         ("tree_proof",(64,)), ("policy_digest",(64,)), ("local_project",(16,))):
        value = d[field]
        if value is None and field != "source_run":
            continue
        if not isinstance(value,str) or len(value) not in sizes or not re.fullmatch("[0-9a-f]+",value):
            raise ValueError("Invalid report identity.")
    if not isinstance(d["checks"], list) or len(d["checks"]) > len(CHECK_IDS):
        raise ValueError("Invalid check coverage.")
    for check in d["checks"]:
        if (not isinstance(check, dict) or set(check) != {"check", "outcome", "observations"}
                or check["check"] not in (*CHECK_IDS, "infra.review") or check["outcome"] not in
                ("not-applicable", "clean", "findings", "incomplete") or type(check["observations"]) != int
                or check["observations"] < 0):
            raise ValueError("Invalid check summary.")
    if (not isinstance(d["created"], str) or len(d["created"]) > 40 or
            not re.fullmatch(r"[0-9TZ:+.\- ]+", d["created"]) or datetime.fromisoformat(d["created"]).tzinfo is None):
        raise ValueError("Invalid report timestamp.")
    if d["decision"] not in ("BLOCK","INCOMPLETE","REVIEW","PASS") or d["coverage"] not in ("complete","partial","failed","empty"):
        raise ValueError("Invalid decision or coverage.")
    if (not isinstance(d["effects"],dict)
            or set(d["effects"]) != {"BLOCK","REVIEW","WAIVED"} or any(type(n) != int or n < 0 for n in
            [d["items"], d["gaps"], *d["effects"].values()]) or d["rationale"] != rationale(d)):
        raise ValueError("Invalid shared evidence.")


def approval(url, raw):
    return hashlib.sha256(origin(url).encode() + b"\0" + raw).hexdigest()
