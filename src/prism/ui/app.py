"""Local Streamlit interface. Uses the same prism.service calls as the CLI."""
import hashlib
import inspect
import json
import os
import sys
from pathlib import Path

import streamlit as st

# Streamlit runs this file as a script, including when launched directly from a checkout.
package_dir = Path(__file__).resolve().parents[1]
if "prism" not in sys.modules:
    sys.path.insert(0, str(package_dir.parent))

import prism

if Path(prism.__file__).resolve().parent != package_dir:
    st.error(f"This server loaded PRISM from {prism.__file__}. Restart Streamlit to load the app from {package_dir}.")
    st.stop()

from prism import service

if "infrastructure" not in inspect.signature(service.scan).parameters:
    st.error("The running server has an older PRISM scan service in memory. Restart Streamlit to reload the checkout.")
    st.stop()

from prism import findings as view
from prism import policy
from prism.advice import providers
from prism.contracts.report import PRIORITIES
from prism.findings import check_of, location
from prism.scan.coordinator import CHECK_IDS, DEFAULT_CHECKS
from prism.storage import triage
from prism.ui import picker
from prism.team.local_ui import render as share_report
from prism.team.payload import origin

STATUS_ICONS = {"new": "🆕", "persistent": "⏳", "resolved": "✅", "unverified": "❔"}
OUTCOME_ICONS = {"clean": "✅ clean", "findings": "⚠️ findings", "not-applicable": "➖ not applicable",
                 "incomplete": "❔ incomplete"}
DECISION_STYLE = {"PASS": st.success, "REVIEW": st.warning, "BLOCK": st.error, "INCOMPLETE": st.warning}
PRIORITY_LABELS = {"high": "🔴 high", "medium": "🟠 medium", "low": "🟡 low"}
TRIAGE_LABELS = {"open": "open", "in progress": "🛠 in progress", "accepted risk": "🟦 accepted risk",
                 "false positive": "⚪ false positive"}
SORTS = {"Priority": "priority", "Check": "check", "Location": "location", "Rule": "rule", "Triage status": "status"}

st.set_page_config(page_title="PRISM", layout="wide")
st.title("PRISM · BLACKBOX")
st.caption("Repository-wide security scan: code, secrets, dependencies, containers, runtime and CI/CD. "
           "Review locally or explicitly share a redacted report.")


def select(run_id):
    st.session_state["run_id"] = run_id
    st.query_params["run"] = run_id


def where(finding):
    if check_of(finding) == "containers.images":
        return (f"image {finding.get('image')}   kind: {finding.get('image_kind')}   layer: {finding.get('layer')}   "
                f"digest: {finding.get('digest')}   rule: {finding['rule']}")
    if check_of(finding) == "runtime.passive":
        return f"service {finding.get('runtime_service')}   {finding.get('endpoint')}   rule: {finding['rule']}"
    place = location(finding)
    extra = f"   job: {finding.get('job') or '-'}" if check_of(finding) == "gha.permissions" else (
        f"   service: {finding.get('service') or '-'}")
    return f"{place}{extra}   rule: {finding['rule']}"


if "run_id" not in st.session_state:
    # `prism ui --run ID` passes the run through the environment; an explicit ?run= in the URL wins.
    initial = st.query_params.get("run") or os.getenv("PRISM_UI_RUN")
    if initial:
        select(initial)
    else:
        st.session_state["run_id"] = None

with st.sidebar:
    st.header("Team workspace")
    try:
        team_url = origin(os.getenv("PRISM_TEAM_URL", "http://127.0.0.1:8610"))
    except ValueError as error:
        st.warning(str(error))
    else:
        st.link_button("Open SENTINEL and recovery", team_url)
        st.caption("Sign in to review services, incidents, recovery plans and shared reports.")
        with st.expander("Start the team site locally"):
            st.code("prism-team serve", language="bash")
    st.header("Scan")
    infra_mode = st.checkbox("Infrastructure review")
    chosen_checks = list(DEFAULT_CHECKS)
    if not infra_mode:
        with st.expander("Checks to run"):
            chosen_checks = st.multiselect("Checks", list(CHECK_IDS), default=list(DEFAULT_CHECKS))
    history = service.list_runs()
    with st.expander("Revision and environment policy"):
        policy_path = st.text_input("Local policy JSON path")
        environment = st.text_input("Target environment")
        snapshot_pin = st.text_input("Required snapshot SHA-256 (optional)")
        baseline = st.selectbox("Scan baseline", [None] + [r["run_id"] for r in history],
                                format_func=lambda v: v or "No baseline")
    inventory_config = st.text_input("Read-only inventory config (optional)") if infra_mode else ""
    file_clicked = st.button("Choose plan or manifest") if infra_mode else False
    st.caption("Select a local folder or ZIP to start the scan.")
    left, right = st.columns(2)
    folder_clicked = left.button("Choose folder", disabled=not chosen_checks)
    zip_clicked = right.button("Choose ZIP", disabled=not chosen_checks)
    with st.expander("Enter a path manually"):
        folder_input = st.text_input("Local repository folder or ZIP file")
        manual = st.button("Run checks", disabled=not folder_input.strip() or not chosen_checks)
    try:
        path = folder_input.strip() if manual else None
        if file_clicked:
            path = picker.choose("infrastructure")
        if folder_clicked or zip_clicked:
            path = picker.choose("folder" if folder_clicked else "zip")
        if path:
            with st.spinner("Scanning: discovery, code, containers, runtime, pipelines"):
                checks = None if chosen_checks == list(DEFAULT_CHECKS) else chosen_checks
                select(service.scan(path, checks=None if infra_mode else checks, infrastructure=infra_mode,
                                    inventory_config=inventory_config or None, baseline_run_id=baseline, policy=policy_path or None,
                                    environment=environment or None, snapshot=snapshot_pin or None)["run_id"])
    except (OSError, ValueError) as error:
        st.error(str(error))
    history = service.list_runs()
    st.header("Saved runs")
    if history:
        labels = {r["run_id"]: f"{r['created'][:19]} · {r['decision']} · {r['run_id'][:8]}" for r in history}
        options = list(labels)
        current = st.session_state.get("run_id")
        if current not in labels:
            current = options[0]
        chosen = st.selectbox("Saved run", options, index=options.index(current), format_func=labels.get)
        if chosen != st.session_state.get("run_id"):
            select(chosen)

requested = st.session_state.get("run_id")
if not history and not requested:
    st.info("Choose a folder or ZIP in the sidebar, or run `prism scan PATH` in a terminal and open the run ID.")
    st.stop()
try:
    report = service.read(requested or history[0]["run_id"])
except ValueError as error:
    st.error(str(error))
    st.stop()
run_id = report["run_id"]
raw_findings = report["findings"]
findings = view.items(report)
coverage = report["coverage"]
checks = report.get("checks", [])
project_id = report["project"].get("id")
triage_error = None
try:
    triaged = triage.load(project_id) if project_id else {}
except triage.TriageError as error:
    triaged = {}
    triage_error = str(error)


def status_of(finding):
    return view.status_of(finding, triaged)


DECISION_STYLE.get(report["decision"], st.info)(f"**{report['decision']}** — {report['decision_rationale']}")
st.text(f"Run {run_id}   created {report['created']}")
if report["project"].get("root"):
    st.text(f"Project {report['project']['root']}")
if report.get("policy"):
    st.subheader("Environment policy")
    for detail in policy.describe(report):
        st.text(detail)
    with st.expander("Policy document and reference evidence"):
        st.json(report["policy"]["document"])
        for check in checks:
            if check["id"] == "gha.references":
                st.json(check["scope"].get("references", []))
if "infrastructure" in report:
    from prism.infra.review import describe
    st.subheader("Infrastructure changes")
    for detail in describe(report):
        st.text(detail)
source_input = report["project"].get("input") or {}
if source_input.get("kind") == "zip":
    st.caption(f"Scanned from ZIP ({source_input['layout']}, {source_input['entries']} files, SHA-256 "
               f"{source_input['sha256'][:16]}…). The extracted copy was removed after the scan."
               + (f" Not extracted: {', '.join(s['path'] for s in source_input.get('skipped', []))}."
                  if source_input.get("skipped") else ""))
if report.get("source_schema") is not None:
    st.info("This run was written by an earlier PRISM format. It is shown read-only and cannot be compared.")

counts = {p: sum(f["priority"] == p for f in findings) for p in PRIORITIES}
untriaged = sum(status_of(f) == "open" for f in findings)
for column, (label, value) in zip(st.columns(6), [
        ("Review items", len(findings)), ("High", counts["high"]), ("Medium", counts["medium"]),
        ("Low", counts["low"]), ("Open (not triaged)", untriaged), ("Coverage", coverage["state"])]):
    column.metric(label, value)
if len(findings) != len(raw_findings):
    st.caption(f"{len(findings)} review items from {len(raw_findings)} findings: an item groups findings that "
               "several checks reported for the same issue on the same component.")

gaps = coverage.get("gaps", [])
tab_findings, tab_coverage, tab_discovered, tab_verify, tab_advice = st.tabs([
    f"Findings ({len(findings)})", f"Coverage ({len(gaps)} gaps)" if gaps else "Coverage",
    "Discovered", "Verify a change", "Recommendations and solutions"])

with tab_findings:
    if triage_error:
        st.error(f"Review labels could not be loaded, so every item is shown as open and status filters cannot "
                 f"match labels. {triage_error}")
    present_checks = sorted({c for f in findings for c in view.checks_of(f)}, key=view.check_order)
    folder_counts = view.folder_counts(findings)
    row = st.columns([2, 3, 2, 3])
    want_priority = row[0].multiselect("Priority", PRIORITIES, placeholder="All priorities",
                                       format_func=PRIORITY_LABELS.get)
    want_check = row[1].multiselect("Check", present_checks, placeholder="All checks")
    want_status = row[2].multiselect("Triage status", triage.STATUSES, placeholder="Any status",
                                     format_func=TRIAGE_LABELS.get)
    hide_folders = row[3].multiselect("Hide folders", list(folder_counts), placeholder="Hide nothing",
                                      format_func=lambda d: f"{d} ({folder_counts[d]})")
    row = st.columns([3, 1])
    search = row[0].text_input("Search title, path, rule, CWE or evidence", placeholder="e.g. subprocess, CVE-2024, "
                               "services/api")
    sort_by = row[1].selectbox("Sort by", list(SORTS))
    shown = view.select(findings, triaged, want_priority, want_check, want_status, hide_folders, search,
                        SORTS[sort_by])
    st.caption(f"Showing {len(shown)} of {len(findings)} review items."
               + (" Select rows to inspect or triage them together." if len(shown) > 1 else ""))

    if not shown:
        st.info("No review items match these filters." if findings else "No findings in this run.")
        selected = []
    else:
        rows = []
        selected = []
        detail_panel = st
        if len(shown) > 1:
            left, detail_panel = st.columns([3, 2], gap="medium")
            table = [dict(id=n, priority=PRIORITY_LABELS.get(f["priority"], f["priority"]),
                          confidence=f.get("confidence") or "", sources=len(view.sources(f)),
                          status=TRIAGE_LABELS[status_of(f)], check=", ".join(view.checks_of(f)), title=f["title"],
                          location=location(f), rule=f.get("rule"), cwe=f.get("cwe") or "")
                     for n, f in shown]
            # Row selection is positional, so any change to the filtered or sorted rows must start a fresh table.
            signature = hashlib.sha256(json.dumps([want_priority, want_check, want_status, hide_folders, search,
                                                   sort_by, triaged], sort_keys=True).encode()).hexdigest()
            event = left.dataframe(
                table, hide_index=True, height=min(38 + 35 * len(table), 560), on_select="rerun",
                selection_mode="multi-row", key=f"findings-{run_id}-{signature[:16]}",
                column_config={
                    "id": st.column_config.NumberColumn("#", width="small"),
                    "priority": st.column_config.TextColumn("Priority", width="small"),
                    "confidence": st.column_config.TextColumn("Confidence", width="small"),
                    "sources": st.column_config.NumberColumn("Sources", width="small"),
                    "status": st.column_config.TextColumn("Triage", width="small"),
                    "check": st.column_config.TextColumn("Check", width="small"),
                    "title": st.column_config.TextColumn("Title", width="large"),
                    "location": st.column_config.TextColumn("Location", width="medium"),
                    "rule": st.column_config.TextColumn("Rule", width="medium"),
                    "cwe": st.column_config.TextColumn("CWE", width="small")})
            rows = [i for i in event.selection.rows if i < len(shown)] if event else []
            selected = [shown[i][1] for i in rows]
        focus_number, focus = next(((shown[i][0], shown[i][1]) for i in rows), shown[0])
        with detail_panel.container(border=True):
            st.markdown(f"**#{focus_number} · {PRIORITY_LABELS.get(focus['priority'], focus['priority'])} · "
                        f"{check_of(focus)}**")
            st.markdown(f"**{focus['title']}**")
            st.code(where(focus), language=None)
            st.caption(f"Affected component · {focus['component']['label']}")
            if focus.get("rationale"):
                st.markdown(f"**Why this priority.** {focus['rationale']}")
            for missing in focus.get("missing_evidence") or []:
                st.caption(f"Missing evidence: {missing}")
            st.write(focus["evidence"])
            for unknown in focus.get("unknowns") or []:
                st.caption(f"Unknown: {unknown}")
            if focus.get("remedy"):
                st.caption(f"Suggested direction: {focus['remedy']}")
            facts = [f"CWE {focus['cwe']}" if focus.get("cwe") else None, focus.get("tool"),
                     focus.get("rule_version"), f"severity {focus['severity']}" if focus.get("severity") else None]
            st.caption(" · ".join(x for x in facts if x))
            observed = view.sources(focus)
            if len(observed) > 1:
                st.markdown(f"**Contributing observations ({len(observed)})**")
                for source in observed:
                    st.caption(f"{source.get('tool')} · {source.get('rule')} · {source.get('severity') or '-'} · "
                               f"{location(dict(source, check=source.get('check')))} · "
                               f"{source.get('rule_version')}")
                    st.text(source.get("evidence") or "")
            note = view.note_of(focus, triaged)
            if note:
                st.caption(f"Triage note: {note}")
            if len(selected) > 1:
                st.caption(f"{len(selected)} rows selected; showing the first. Triage below applies to all of "
                           "them.")

    if project_id and shown:
        targets = selected or [focus]
        with st.container(border=True):
            st.markdown(f"**Triage {len(targets)} finding{'s' if len(targets) != 1 else ''}**"
                        + ("" if selected else " (the one shown; select rows to triage several)"))
            row = st.columns([2, 4, 1, 2], vertical_alignment="bottom")
            marker = f"{run_id}-{'-'.join(f.get('key', '') for f in targets[:50])}"
            new_status = row[0].selectbox("Set status", triage.STATUSES, format_func=TRIAGE_LABELS.get,
                                          index=triage.STATUSES.index(status_of(targets[0])),
                                          key=f"triage-status-{marker}")
            new_note = row[1].text_input("Note (kept locally, never sent anywhere)", key=f"triage-note-{marker}",
                                         value=view.note_of(targets[0], triaged) if len(targets) == 1 else "")
            if row[2].button("Save", key=f"triage-save-{marker}"):
                try:
                    view.set_status(project_id, targets, new_status, new_note)
                    st.rerun()
                except triage.TriageError as error:
                    st.error(str(error))
            if row[3].button(f"Apply status to all {len(shown)} shown", key=f"triage-all-{marker}",
                             disabled=len(shown) < 2):
                try:
                    view.set_status(project_id, [f for _, f in shown], new_status)
                    st.rerun()
                except triage.TriageError as error:
                    st.error(str(error))
            st.caption("Triage is a local review label stored under the PRISM data folder. It does not change the "
                       "decision; only rerunning the checks can show a finding is fixed.")

    if shown:
        export = view.export_rows(shown, triaged)
        row = st.columns(4)
        row[0].download_button("Download shown as CSV", view.to_csv(export), f"prism-{run_id[:8]}-findings.csv",
                               "text/csv")
        row[1].download_button("Download shown as JSON", json.dumps(export, indent=2),
                               f"prism-{run_id[:8]}-findings.json", "application/json")
    if report.get("notes"):
        with st.expander(f"Report notes ({len(report['notes'])})"):
            for note in report["notes"]:
                st.caption(note)

with tab_coverage:
    st.subheader(f"Coverage: {coverage['state']}")
    if checks:
        coverage_rows = [dict(stage=c["stage"], check=c["id"], tool=f"{c['tool']} {c['tool_version'] or ''}".strip(),
                              outcome=OUTCOME_ICONS.get(c["outcome"], c["outcome"]), findings=c["finding_count"],
                              reason=c.get("reason") or "") for c in checks]
        if len(coverage_rows) == 1:
            row = coverage_rows[0]
            st.text(f"{row['stage']} · {row['check']} · {row['tool']} · {row['outcome']} · {row['findings']} findings")
            if row["reason"]:
                st.caption(row["reason"])
        else:
            st.dataframe(coverage_rows, hide_index=True)
    for gap in gaps:
        st.warning(gap)
    notes = [(c["id"], n) for c in checks for n in c.get("notes", [])]
    if notes:
        with st.expander(f"Check notes ({len(notes)})"):
            for check_id, note in notes:
                st.caption(f"{check_id}: {note}")
    rows = []
    for entry in coverage.get("files", []):
        rows.append(dict(file=entry["path"], job="", state=entry["state"],
                         detail=entry.get("reason") or "; ".join(entry.get("gaps", []))))
        rows.extend(dict(file=entry["path"], job=j["job"], state=j["state"], detail=j.get("reason") or "")
                    for j in entry.get("jobs", []))
    if rows:
        st.caption("GitHub Actions workflows and jobs (native permission check)")
        st.dataframe(rows, hide_index=True)

with tab_discovered:
    inventory = report.get("inventory")
    if not inventory:
        st.info("This run has no discovery inventory.")
    else:
        st.text(f"{inventory['file_count']} files · languages: {', '.join(inventory['languages']) or 'none'} · "
                f"{len(inventory['dockerfiles'])} Dockerfile(s) · {len(inventory['images'])} image(s) · "
                f"{len(inventory['ci'])} CI file(s)")
        if inventory["services"]:
            st.dataframe([dict(service=s["path"], languages=", ".join(s["languages"]),
                               manifests=", ".join(s["manifests"]), dockerfiles=", ".join(s["dockerfiles"]))
                          for s in inventory["services"].values()], hide_index=True)
        image_targets = {t["id"]: t for c in checks if c["id"] == "containers.images" for t in c["targets"]}
        if inventory["images"]:
            st.dataframe([dict(image=i["ref"], kinds=", ".join(i["kinds"]), consumers=", ".join(i["consumers"]),
                               scanned=image_targets.get(i["ref"], {}).get("state", "-"),
                               digest=image_targets.get(i["ref"], {}).get("digest") or "")
                          for i in inventory["images"]], hide_index=True)
        if inventory["ci"]:
            st.caption("CI files: " + ", ".join(f"{c['path']} ({c['provider']})" for c in inventory["ci"]))
        excluded = inventory.get("excluded", [])
        if excluded:
            with st.expander(f"Excluded paths ({len(excluded)})"):
                st.dataframe([dict(path=e["path"], reason=e["reason"]) for e in excluded], hide_index=True)


def show_comparison(comparison):
    if comparison.get("policy_decisions"):
        st.json(comparison["policy_decisions"])
    if comparison.get("review_items") is not None:
        st.write("Review items: " + ", ".join(f"{n} {s}" for s, n in comparison["review_summary"].items()))
        for entry in comparison["review_items"]:
            if entry["status"] != "new":
                st.caption(f"{STATUS_ICONS[entry['status']]} {entry['status']} · {entry.get('component') or '?'} · "
                           f"{entry.get('title')}: {entry['reason']}")
        st.write("Findings:")
    st.write(", ".join(f"{n} {s}" for s, n in comparison["summary"].items()))
    for reason in comparison["incompatibility"]:
        st.warning(f"Not comparable: {reason}")
    st.dataframe([dict(status=f"{STATUS_ICONS[e['status']]} {e['status']}", check=e.get("check", "gha.permissions"),
                       target=e.get("target") or e["file"], job=e.get("job"), scope=e.get("scope"),
                       baseline_line=e["baseline_line"], current_line=e["current_line"], rule=e["rule"],
                       reason=e["reason"]) for e in comparison["findings"]],
                 hide_index=True)


with tab_verify:
    if report.get("comparison"):
        st.markdown(f"Compared with baseline `{report['comparison']['baseline_run_id']}`")
        show_comparison(report["comparison"])
    if report["project"].get("root"):
        st.caption("Fix locally, then rerun the same checks and compare with this run.")
        if st.button("Rerun checks and compare with this run"):
            try:
                with st.spinner("Rerunning the same checks"):
                    select(service.rerun(run_id)["run_id"])
                st.rerun()
            except (OSError, ValueError) as error:
                st.error(str(error))
    others = [r["run_id"] for r in history if r["run_id"] != run_id and not r["legacy"]
              and r["root"] == report["project"].get("root")]
    if others:
        with st.expander("Compare with another run of this project"):
            baseline = st.selectbox("Baseline run", others, format_func=lambda r: r[:8])
            show_comparison(service.compare_runs(baseline, run_id))

with tab_advice:
    provider = st.selectbox("AI provider", list(providers.PROVIDERS),
                            format_func=lambda p: providers.PROVIDERS[p].label)
    model = st.text_input("Model ID", key=f"model-{provider}")
    session_key = st.text_input(f"API key for this session ({providers.PROVIDERS[provider].key_env} is also read)",
                                type="password", key=f"key-{provider}")
    if not providers.resolve_key(provider, session_key):
        st.info(providers.MISSING_KEY)
    elif not findings:
        st.info("There are no findings to send.")
    elif not model.strip():
        st.info("Enter a model ID to preview the evidence that would be sent.")
    else:
        body = providers.request_body(report, provider, model)
        token = providers.approval_token(body)
        st.caption("Evidence that would be sent. File paths, package and image names, endpoints, job names, "
                   "project paths, source and secret values are excluded.")
        st.json(providers.evidence(report))
        approved = st.checkbox("I approve sending exactly this evidence", key=f"approve-{run_id}-{provider}-{token}")
        if st.button("Send evidence and generate suggestions", disabled=not approved):
            try:
                answer = providers.recommend(report, provider, model, approved_token=token, session_key=session_key)
                st.markdown("**AI suggestions (not verified; rerun the checks to verify any change)**")
                st.markdown(answer)
            except providers.AdviceError as error:
                st.error(str(error))

share_report(st, run_id)
