"""GitHub Actions workflow reader and permission resolver.

Ported from taudit `crates/taudit-parse-gha/src/lib.rs` at
bb7ae189ffdeb387f55f633ce67b6ef01e817c28 (MIT, Copyright (c) 2026 Ryan Tilcock).
See PROVENANCE.md for the upstream line ranges and local modifications; the
main ones are source locations on every declaration and explicit per-job states.
"""
from dataclasses import dataclass, field

import yaml

# Scope -> accepted levels, from the `permissions` syntax table at
# https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax (retrieved 2026-12-24).
# Any other scope or level is unsupported: PRISM cannot establish what GitHub would grant.
_RWN = frozenset({"read", "write", "none"})
SCOPE_LEVELS = {
    "actions": _RWN, "artifact-metadata": _RWN, "attestations": _RWN, "checks": _RWN, "code-quality": _RWN,
    "contents": _RWN, "copilot-requests": frozenset({"write", "none"}), "deployments": _RWN,
    "discussions": _RWN, "id-token": frozenset({"write", "none"}), "issues": _RWN, "packages": _RWN,
    "pages": _RWN, "pull-requests": _RWN, "security-events": _RWN, "statuses": _RWN,
    "vulnerability-alerts": frozenset({"read", "none"}),
}
_NULL = "tag:yaml.org,2002:null"
_MERGE = "tag:yaml.org,2002:merge"


class Unsupported(Exception):
    def __init__(self, reason, line):
        super().__init__(reason)
        self.reason, self.line = reason, line


@dataclass
class Declaration:
    kind: str                      # "write-all", "read-all" or "map"
    line: int                      # line of the `permissions:` key
    text: str                      # normalized, e.g. "write-all" or "{ contents: read, packages: write }"
    scopes: dict = field(default_factory=dict)   # scope -> {"level": str, "line": int}


@dataclass
class Job:
    job: str
    line: int
    state: str                     # resolved | default-unknown | unsupported
    source: str                    # job | workflow | none
    declaration: Declaration = None
    reason: str = None
    unknowns: list = field(default_factory=list)
    calls: str = None


@dataclass
class Workflow:
    state: str                     # complete | partial | failed
    reason: str = None
    line: int = None
    triggers: list = field(default_factory=list)
    declaration: Declaration = None
    declaration_error: Unsupported = None
    jobs: list = field(default_factory=list)
    gaps: list = field(default_factory=list)
    file_gaps: list = field(default_factory=list)   # gaps that leave every job's result in this file in doubt


def _line(node):
    return node.start_mark.line + 1


def _clip(text, limit=60):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _mapping(node, what):
    """Mapping entries keyed by scalar text, rejecting shapes whose meaning PRISM would have to guess."""
    if not isinstance(node, yaml.MappingNode):
        raise Unsupported(f"{what} is not a mapping", _line(node))
    entries = {}
    for key, value in node.value:
        if not isinstance(key, yaml.ScalarNode):
            raise Unsupported(f"{what} has a non-scalar key", _line(key))
        if key.tag == _MERGE:
            raise Unsupported(f"{what} uses a YAML merge key (<<)", _line(key))
        if key.value in entries:
            raise Unsupported(f"{what} repeats the key '{_clip(key.value)}'", _line(key))
        entries[key.value] = (key, value)
    return entries


def parse_declaration(key, value):
    """`permissions:` accepts write-all, read-all or a scope map (taudit `Permissions` enum)."""
    line = _line(key)
    if isinstance(value, yaml.ScalarNode):
        text = value.value.strip()
        if value.tag == _NULL or not text:
            raise Unsupported("permissions has no value", line)
        if "${{" in text:
            raise Unsupported("permissions uses an expression that GitHub evaluates at run time", line)
        if text in ("write-all", "read-all"):
            return Declaration(kind=text, line=line, text=text)
        raise Unsupported(f"permissions value '{_clip(text)}' is not write-all, read-all or a scope map", line)
    if not isinstance(value, yaml.MappingNode):
        raise Unsupported("permissions is a list; expected write-all, read-all or a scope map", line)
    declaration = Declaration(kind="map", line=line, text="")
    for scope, (scope_key, level_node) in _mapping(value, "permissions").items():
        if not isinstance(level_node, yaml.ScalarNode) or level_node.tag == _NULL:
            raise Unsupported(f"permission '{_clip(scope)}' has no scalar level", _line(scope_key))
        level = level_node.value.strip()
        if "${{" in level or "${{" in scope:
            raise Unsupported(f"permission '{_clip(scope)}' uses a run-time expression", _line(scope_key))
        if scope not in SCOPE_LEVELS:
            raise Unsupported(f"permission scope '{_clip(scope)}' is not a recognized GITHUB_TOKEN scope",
                              _line(scope_key))
        if level not in SCOPE_LEVELS[scope]:
            accepted = ", ".join(sorted(SCOPE_LEVELS[scope]))
            raise Unsupported(f"permission '{scope}' has level '{_clip(level)}'; GitHub accepts {accepted}",
                              _line(scope_key))
        declaration.scopes[scope] = dict(level=level, line=_line(scope_key))
    declaration.text = "{ " + ", ".join(f"{s}: {v['level']}" for s, v in sorted(declaration.scopes.items())) + " }"
    if not declaration.scopes:
        declaration.text = "{}"
    return declaration


def _triggers(node):
    if isinstance(node, yaml.ScalarNode):
        return [node.value]
    if isinstance(node, yaml.SequenceNode):
        return [n.value for n in node.value if isinstance(n, yaml.ScalarNode)]
    if isinstance(node, yaml.MappingNode):
        return [k.value for k, _ in node.value if isinstance(k, yaml.ScalarNode)]
    return []


def _context_unknowns(triggers):
    notes = []
    if "pull_request" in triggers:
        notes.append("for pull_request runs from forks, whether the token keeps write scopes depends on the "
                     "repository setting for sending write tokens to fork pull requests, which was not observed")
    if "workflow_call" in triggers:
        notes.append("when called as a reusable workflow, the caller's permissions cap this job")
    return notes


def _failed(reason, line=None):
    return Workflow(state="failed", reason=reason if line is None else f"{reason} (line {line})", line=line)


def parse_workflow(text):
    """Resolve the declared GITHUB_TOKEN permissions of every job in one workflow file."""
    try:
        documents = yaml.compose_all(text, Loader=yaml.SafeLoader)
        root = next(documents, None)
        extra_documents = next(documents, None) is not None
    except yaml.MarkedYAMLError as error:
        mark = error.problem_mark or error.context_mark
        line = mark.line + 1 if mark else None
        return _failed(f"YAML could not be parsed: {error.problem or error.context}", line)
    except yaml.YAMLError as error:
        return _failed(f"YAML could not be parsed: {_clip(error, 120)}")
    except RecursionError:
        return _failed("YAML nesting is too deep to read safely")
    if root is None:
        return _failed("the file contains no YAML document")
    try:
        top = _mapping(root, "the workflow")
        if "jobs" not in top:
            raise Unsupported("the workflow has no jobs mapping", _line(root))
        jobs_key, jobs_node = top["jobs"]
        jobs = _mapping(jobs_node, "jobs")
        if not jobs:
            raise Unsupported("the workflow defines no jobs", _line(jobs_key))
    except Unsupported as error:
        return _failed(error.reason, error.line)

    workflow = Workflow(state="complete")
    if extra_documents:
        gap = "the file contains several YAML documents; only the first was analyzed"
        workflow.gaps.append(gap)
        workflow.file_gaps.append(gap)
    if "on" in top:
        workflow.triggers = _triggers(top["on"][1])
    if "permissions" in top:
        try:
            workflow.declaration = parse_declaration(*top["permissions"])
        except Unsupported as error:
            workflow.declaration_error = error
            workflow.gaps.append(f"workflow-level {error.reason} (line {error.line})")
    context = _context_unknowns(workflow.triggers)

    for name, (key, node) in jobs.items():
        job = Job(job=name, line=_line(key), state="resolved", source="job", unknowns=list(context))
        workflow.jobs.append(job)
        try:
            body = _mapping(node, f"job '{_clip(name)}'")
            if "uses" in body and isinstance(body["uses"][1], yaml.ScalarNode):
                job.calls = body["uses"][1].value
                job.unknowns.append(f"calls reusable workflow '{_clip(job.calls, 100)}'; "
                                    "the called workflow's own declarations were not analyzed")
                workflow.gaps.append(f"job '{name}' calls a reusable workflow that was not analyzed")
            if "permissions" in body:
                job.declaration = parse_declaration(*body["permissions"])
            elif workflow.declaration_error:
                job.source = "workflow"
                raise Unsupported("inherits an unsupported workflow-level declaration",
                                  workflow.declaration_error.line)
            elif workflow.declaration:
                job.source, job.declaration = "workflow", workflow.declaration
            else:
                job.state, job.source = "default-unknown", "none"
                job.unknowns.insert(0, "no permissions are declared for this job or workflow; the effective "
                                       "token comes from the repository or organization default setting")
        except Unsupported as error:
            job.state, job.reason = "unsupported", f"{error.reason} (line {error.line})"
    if workflow.gaps or any(j.state == "unsupported" for j in workflow.jobs):
        workflow.state = "partial"
    return workflow
