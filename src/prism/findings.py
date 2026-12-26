"""Filtering, sorting and export of a report's review items, shared by the CLI and the UI.

A review item is one issue: either a single finding or findings that several checks reported for
the same component (prism.contracts.groups). The helpers also accept plain findings.
"""
import csv
import io
import json

from prism.contracts import groups
from prism.contracts.report import PRIORITIES
from prism.scan.coordinator import CHECK_IDS
from prism.storage import triage

SORTS = ("priority", "check", "location", "rule", "status")
IMAGES_FOLDER = "(container images)"
RUNTIME_FOLDER = "(runtime)"
ROOT_FOLDER = "(repository root)"


def items(report):
    entries = groups.items_of(report)
    # Older review items omit the package occurrence fields retained by their source finding.
    occurrences = {f.get("key"): f for f in report.get("findings", []) if f.get("check")=="containers.images"}
    if not occurrences:
        return entries
    def occurrence(entry):
        if entry.get("check")!="containers.images":
            return entry
        source=next((occurrences[k] for k in entry.get("members",[]) if k in occurrences),{})
        return {**entry, **{k:source[k] for k in ("package_target","package_layer") if source.get(k)}}
    return [occurrence(e) for e in entries]


def check_of(finding):
    return finding.get("check", "gha.permissions")


def checks_of(entry):
    return entry.get("checks") or [check_of(entry)]


def check_order(check):
    return CHECK_IDS.index(check) if check in CHECK_IDS else len(CHECK_IDS)


def priority_order(priority):
    return PRIORITIES.index(priority) if priority in PRIORITIES else len(PRIORITIES)


def path_of(finding):
    if check_of(finding) in ("containers.images", "runtime.passive"):
        return ""
    return finding.get("file") or finding.get("target") or ""


def location(finding):
    if check_of(finding) == "containers.images":
        return f"{finding.get('image')} · {finding.get('layer') or finding.get('image_kind') or 'image'}"
    if check_of(finding) == "runtime.passive":
        return f"{finding.get('runtime_service')} · {finding.get('endpoint')}"
    path = path_of(finding) or "?"
    return f"{path}:{finding['line']}" if finding.get("line") else path


def folder(finding):
    if check_of(finding) == "containers.images":
        return IMAGES_FOLDER
    if check_of(finding) == "runtime.passive":
        return RUNTIME_FOLDER
    path = path_of(finding)
    return path.split("/", 1)[0] + "/" if "/" in path else ROOT_FOLDER


def folder_counts(entries):
    counts = {}
    for entry in entries:
        counts[folder(entry)] = counts.get(folder(entry), 0) + 1
    return dict(sorted(counts.items()))


def normalize_prefix(prefix):
    """`build` and `build/` both mean the folder; pseudo folders such as `(runtime)` are kept as given."""
    prefix = prefix.strip()
    if prefix.startswith("("):
        return prefix
    prefix = prefix.removeprefix("./")
    return prefix if prefix.endswith("/") else prefix + "/"


def label_keys(entry):
    return list(dict.fromkeys(k for k in [entry.get("key"), *(entry.get("members") or [])] if k))


def set_status(project_id, entries, status, note=None):
    keys = []
    inherited = {}
    for item in entries:
        group, *members = label_keys(item)
        keys.extend([group, *members])
        inherited[group] = [*members, item.get("legacy_key")]
    return triage.update(project_id, keys, status, note, inherited=inherited)


def _label(entry, triaged):
    """The review label of an item: its own, else the first label given earlier to one of its findings."""
    for key in [*label_keys(entry), entry.get("legacy_key")]:
        if key and key in triaged:
            return triaged[key]
    return {}


def status_of(entry, triaged):
    return _label(entry, triaged).get("status", "open")


def note_of(entry, triaged):
    return _label(entry, triaged).get("note", "")


def sources(entry):
    return entry.get("sources") or [dict(key=entry.get("key"), check=check_of(entry), tool=entry.get("tool"),
                                         rule=entry.get("rule"), rule_version=entry.get("rule_version"),
                                         severity=entry.get("severity"), file=entry.get("file"),
                                         line=entry.get("line"), evidence=entry.get("evidence"))]


def select(entries, triaged, priorities=(), checks=(), statuses=(), hide=(), search="", sort="priority"):
    """Entries that pass every filter, as (number in the report, entry), in the requested order.

    Empty filters match everything. `hide` holds folder prefixes or pseudo folders from folder().
    `priority` uses the shared review order; the other sorts are stable, so ties keep the report order.
    """
    hide = [normalize_prefix(p) for p in hide]
    search = search.strip().lower()

    def matches(entry):
        if priorities and entry["priority"] not in priorities:
            return False
        if checks and not set(checks_of(entry)) & set(checks):
            return False
        if statuses and status_of(entry, triaged) not in statuses:
            return False
        path = path_of(entry)
        if any(folder(entry) == p or (path and path.startswith(p)) for p in hide):
            return False
        if search:
            fields = ("title", "rule", "cwe", "evidence", "remedy", "job", "rationale")
            text = " ".join(str(entry.get(k) or "") for k in fields)
            text += " " + " ".join(f"{s.get('tool')} {s.get('rule')} {s.get('evidence')}" for s in sources(entry))
            text += " " + str((entry.get("component") or {}).get("label") or "")
            return search in f"{location(entry)} {text}".lower()
        return True

    keys = {
        "priority": lambda e: groups.order_key(e) if e.get("confidence") else
        (priority_order(e["priority"]), 0, 0, check_order(check_of(e))),
        "check": lambda e: (check_order(check_of(e)), priority_order(e["priority"])),
        "location": lambda e: location(e).lower(),
        "rule": lambda e: str(e.get("rule") or ""),
        "status": lambda e: triage.STATUSES.index(status_of(e, triaged)),
    }
    chosen = [(n, e) for n, e in enumerate(entries, 1) if matches(e)]
    return sorted(chosen, key=lambda item: keys[sort](item[1]))


def export_rows(selected, triaged):
    rows = []
    for n, e in selected:
        observed = sources(e)
        rows.append(dict(
            id=n, key=e.get("key") or "", priority=e["priority"], confidence=e.get("confidence") or "",
            severity=e.get("severity") or "", triage=status_of(e, triaged), triage_note=note_of(e, triaged),
            check=check_of(e), checks=checks_of(e), sources=len(observed), title=e["title"],
            component=(e.get("component") or {}).get("label") or location(e), location=location(e),
            rule=e.get("rule"), cwe=e.get("cwe") or "", rationale=e.get("rationale") or "",
            missing_evidence=e.get("missing_evidence") or [], evidence=e["evidence"], remedy=e.get("remedy") or "",
            observations=[dict(check=s.get("check"), tool=s.get("tool"), rule=s.get("rule"),
                               rule_version=s.get("rule_version"), severity=s.get("severity"),
                               location=location(dict(s, check=s.get("check"))), evidence=s.get("evidence"),
                               key=s.get("key")) for s in observed]))
    return rows


def _flat(value):
    if isinstance(value, list):
        return json.dumps(value, ensure_ascii=False)
    return value


def to_csv(rows):
    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows({k: _flat(v) for k, v in row.items()} for row in rows)
    return buffer.getvalue()
