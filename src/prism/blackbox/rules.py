"""Permission rules evaluated on resolved jobs.

Rule intent follows taudit `over_privileged_identity` and
`no_workflow_level_permissions_block` (crates/taudit-core/src/rules.rs at
bb7ae189, MIT). Scope classification, priorities and wording are PRISM's own;
see PROVENANCE.md for the intentional differences.
"""
from prism.contracts.report import finding_key

CHECK = "gha.permissions"
CHECK_VERSION = "1"
RULES = {
    "gha.permissions.write-all": dict(
        version="1", priority="high", title="Job token declared with write-all permissions",
        remedy="Replace write-all with the specific scopes the job needs, for example `contents: read`."),
    "gha.permissions.write-scope": dict(
        version="1", priority="medium", title="Job token declared with a write scope",
        remedy="Confirm the job needs this write scope; otherwise set it to read or none."),
    "gha.permissions.undeclared": dict(
        version="1", priority="medium", title="Job token permissions are not declared",
        remedy="Declare `permissions:` at workflow or job level so the token scope does not depend on "
               "repository settings."),
}


def _where(job):
    return "declared on the job" if job.source == "job" else "inherited from the workflow-level declaration"


def _finding(rule, path, job, anchor, line, declaration_text, evidence, scope=None, level=None):
    meta = RULES[rule]
    return dict(key=finding_key(rule, path, anchor), rule=rule, rule_version=meta["version"], title=meta["title"],
                priority=meta["priority"], file=path, line=line, job=job.job, job_line=job.line, scope=scope,
                level=level, source=job.source, declaration=declaration_text, evidence=evidence,
                remedy=meta["remedy"], unknowns=list(job.unknowns))


def evaluate(path, workflow):
    findings = []
    for job in workflow.jobs:
        if job.state == "default-unknown":
            findings.append(_finding(
                "gha.permissions.undeclared", path, job, f"job={job.job}", job.line, None,
                f"Job '{job.job}' has no permissions declaration at job or workflow level (job defined at line "
                f"{job.line}). Its token scope is the repository or organization default, which is not visible "
                "in the repository."))
            continue
        if job.state != "resolved":
            continue
        declaration = job.declaration
        if declaration.kind == "write-all":
            findings.append(_finding(
                "gha.permissions.write-all", path, job, f"job={job.job}", declaration.line, "permissions: write-all",
                f"Job '{job.job}' declares `permissions: write-all` at line {declaration.line}, {_where(job)}. "
                "This requests write access for every scope that supports write."))
        elif declaration.kind == "map":
            for scope, grant in sorted(declaration.scopes.items()):
                if grant["level"] == "write":
                    findings.append(_finding(
                        "gha.permissions.write-scope", path, job, f"job={job.job};scope={scope}", grant["line"],
                        f"{scope}: write",
                        f"Job '{job.job}' requests `{scope}: write` at line {grant['line']}, {_where(job)}. "
                        "Scopes not listed in a permissions map are set to none.", scope=scope, level="write"))
    return findings
