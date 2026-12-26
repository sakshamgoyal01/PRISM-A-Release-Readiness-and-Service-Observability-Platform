"""Workspace navigation and task entry points shared by the local and team hosts."""
from prism.team.web import h


def sidebar(current, destinations, local, project):
    groups = [
        ("Workspace", [("/", "Overview")]),
        ("Release engineering", [(p, destinations[p]) for p in ("/scans", "/reviews", "/infrastructure")]),
        ("Service operations", [(p, destinations[p]) for p in ("/services", "/incidents", "/recovery")]),
        ("Administration", [("/pilots", "Governance")]),
    ]
    if local:
        groups[1][1].append(("/blackbox/setup", "Scan settings"))
    if project:
        groups[-1][1].append(("/members", "Project access"))
    html = []
    for title, links in groups:
        items = "".join(f'<a href="{path}"' + (' aria-current="page"' if path == current else '')
                        + f'>{label}</a>' for path,label in links)
        html.append(f'<div class="rail-group"><span>{title}</span>{items}</div>')
    return '<nav class="rail" aria-label="Workspace">' + "".join(html) + '</nav>'


def tasks(local, project):
    cards = []
    if local:
        cards.extend([
            ("/scans", "Scan a folder or ZIP", "Review blockers, coverage gaps and suggested fixes."),
            ("/scans?stage=ci", "Test a pipeline", "Inspect workflow definitions and run supported jobs locally."),
        ])
    cards.extend([
        ("/reviews", "Review a release", "Open shared findings, handoffs and release decisions."),
        ("/infrastructure", "Inspect infrastructure changes", "Review plans, drift and required approvals."),
        ("/services", "Monitor a service", "Inspect connections, collection schedules and saved readings."),
        ("/incidents", "Investigate incidents", "Follow ownership, timelines and recovery evidence."),
        ("/recovery", "Review recovery drills", "Inspect restore plans, objectives and handback decisions."),
        ("/pilots", "Review governance controls", "Open workload controls, access reviews and audit evidence."),
    ])
    if project and project["role"] == "owner":
        cards.append(("/members", "Manage project members", "Grant or revoke access to shared evidence."))
    return ('<h2>Workspace tools</h2><div class="task-grid">' +
            "".join(f'<a class="task-card" href="{path}"><strong>{h(title)}</strong>'
                    f'<span>{h(description)}</span></a>' for path,title,description in cards) + '</div>')


STYLE = """
body {--rail-width:13.5rem}
.skip-main {position:absolute;left:1rem;top:-10rem;z-index:5;background:white;padding:.6rem}
.skip-main:focus {top:1rem}
.workspace-bar {background:#172f37;color:#fff;padding:.8rem clamp(1rem,3vw,3rem)}
.workspace-bar strong {letter-spacing:.16em;font-size:1.12rem}
.workspace-bar span {color:#c9e0df;font-size:.9rem}
.workspace-layout {display:grid;grid-template-columns:var(--rail-width) minmax(0,1fr);min-height:calc(100vh - 3.4rem)}
nav.rail[aria-label=Workspace] {display:flex;flex-direction:column;flex-wrap:nowrap;align-items:stretch;
  gap:1.3rem;padding:1.4rem .85rem;background:#eaf0f0;border-right:1px solid #cedadb}
.rail-group {display:grid;gap:.1rem}
.rail-group span {font-weight:700;font-size:.73rem;letter-spacing:.055em;text-transform:uppercase;color:#48616a;padding:.3rem .65rem}
nav.rail a {font-size:.94rem;padding:.5rem .65rem;border-radius:.4rem}
nav.rail a[aria-current] {background:white;color:#123f3a;box-shadow:inset 3px 0 #207365}
.workspace-layout main {width:100%;min-width:0;max-width:86rem;padding:1.3rem clamp(1rem,3vw,3rem) 4rem}
.home-intro {display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap;background:#173d3e;color:#fff;padding:clamp(1rem,3vw,2rem)}
.home-intro h2 {margin:0;font-size:clamp(1.4rem,3vw,2rem)}.home-intro p {margin:.3rem 0;color:#d5e9e5}
.home-intro .primary {background:#def6e8;color:#123e34;font-weight:650;text-decoration:none}
.task-grid {display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,15rem),1fr));gap:.7rem}
.task-card {display:grid;align-content:start;gap:.35rem;padding:1rem;background:white;border:1px solid #c8d6d8;border-radius:.6rem;text-decoration:none}
.task-card strong {color:#13584c}.task-card span {font-size:.9rem;color:#415966}.task-card:hover {background:#f3fbf8;border-color:#668f86}
.report-links {background:transparent;padding:.2rem 0;gap:.4rem}
.report-links a {background:white;border:1px solid #c8d6d8}
@media(max-width:800px){
 .workspace-layout {display:block}
 nav.rail[aria-label=Workspace] {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.5rem;padding:.6rem 1rem}
 .rail-group {align-content:start}.rail-group span {font-size:.67rem}
 nav.rail a {padding:.35rem .6rem}
}
"""
