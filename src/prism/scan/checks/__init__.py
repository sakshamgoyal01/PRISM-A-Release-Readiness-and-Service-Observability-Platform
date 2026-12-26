"""Check results shared by every adapter.

A check records its version, the tool and tool version that produced it, what
it covered (scope and per-target state), its findings and any reason it could
not complete. `outcome` is what the report and decision use:

- clean: completed, no findings
- findings: completed, findings reported
- not-applicable: nothing in the repository for this check to examine
- incomplete: the tool was missing, failed, timed out, or covered only part of
  its scope; any findings it did confirm are still reported
"""
import hashlib
import time
from dataclasses import dataclass, field

from prism.contracts.report import finding_key

STATES = ("complete", "partial", "failed", "missing-tool", "not-applicable")
OUTCOMES = ("clean", "findings", "not-applicable", "incomplete")
SEVERITY_PRIORITY = {"CRITICAL": "high", "HIGH": "high", "ERROR": "high", "MEDIUM": "medium", "WARNING": "medium",
                     "MODERATE": "medium", "LOW": "low", "INFO": "low", "NOTE": "low", "UNKNOWN": "low",
                     "NEGLIGIBLE": "low"}


@dataclass
class Check:
    id: str
    stage: str
    title: str
    version: str
    tool: str
    tool_version: str | None = None
    state: str = "complete"
    reason: str | None = None
    gaps: list = field(default_factory=list)
    targets: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    scope: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    exit_codes: list = field(default_factory=list)
    started: float = field(default_factory=time.monotonic)
    duration_ms: int | None = None

    def gap(self, text):
        self.gaps.append(text)
        if self.state == "complete":
            self.state = "partial"

    def fail(self, state, reason):
        self.state = state
        self.reason = reason

    def target(self, id, kind, state="complete", reason=None, counts_as_gap=True, **extra):
        """Record one examined (or unexamined) target. A target that is not complete is never fix evidence;
        it is also a coverage gap unless it is a recorded scope exclusion (counts_as_gap=False)."""
        entry = dict(id=id, kind=kind, state=state, reason=reason, **extra)
        self.targets.append(entry)
        if state != "complete" and counts_as_gap:
            self.gap(f"{id}: {reason or state}")
        return entry

    @property
    def outcome(self):
        if self.state == "not-applicable":
            return "not-applicable"
        if self.state != "complete":
            return "incomplete"
        return "findings" if self.findings else "clean"

    def finish(self):
        self.duration_ms = int((time.monotonic() - self.started) * 1000)
        return dict(id=self.id, stage=self.stage, title=self.title, version=self.version, tool=self.tool,
                    tool_version=self.tool_version, state=self.state, outcome=self.outcome, reason=self.reason,
                    gaps=list(self.gaps), targets=self.targets, scope=self.scope, notes=self.notes,
                    exit_codes=self.exit_codes, finding_count=len(self.findings), duration_ms=self.duration_ms)

    @property
    def rule_version(self):
        return f"{self.tool}@{self.tool_version or 'unknown'}/{self.id}@{self.version}"

    def finding(self, rule, target, anchor, priority, title, evidence, *, file=None, line=None, service=None,
                severity=None, remedy=None, **extra):
        item = dict(key=finding_key(f"{self.id}:{rule}", target, anchor), check=self.id, stage=self.stage,
                    tool=self.tool, rule=rule, rule_version=self.rule_version, title=title, priority=priority,
                    severity=severity, target=target, file=file, line=line, service=service, evidence=evidence,
                    remedy=remedy, unknowns=[], **extra)
        if extra.get("installed") is not None:
            # A lockfile or image can carry several installed versions or package locations.
            item["legacy_key"] = item["key"]
            detail = (anchor, extra.get("installed"), extra.get("package_target"), extra.get("package_layer"))
            item["key"] = finding_key(f"{self.id}:{rule}", target, repr(detail))
        self.findings.append(item)
        return item


def text_anchor(text, seen):
    """Location-independent anchor from source text, numbered for repeated identical text."""
    normalized = " ".join((text or "").split())
    digest = hashlib.sha256(normalized.encode()).hexdigest()[:16]
    seen[digest] = seen.get(digest, 0) + 1
    return f"text={digest};n={seen[digest]}"


def priority(severity):
    return SEVERITY_PRIORITY.get(str(severity or "").upper(), "low")
