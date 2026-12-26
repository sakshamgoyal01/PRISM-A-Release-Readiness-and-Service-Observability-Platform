"""Loopback workspace. Private filesystem access and team membership are independent."""
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import webbrowser
from http.cookies import SimpleCookie, CookieError
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlencode, urlsplit
from wsgiref.simple_server import make_server, WSGIRequestHandler, WSGIServer

from . import navigation
from prism import service
from prism.team import presentation
from prism.team.operations import Operations
from prism.team.recovery.views import redirect
from prism.team.store import Denied, Team, transaction
from prism.team.web import Site, credential, h, page, page_shell

DESTINATIONS = {"/": "Overview", "/scans": "Scans", "/reviews": "Release reviews",
                "/infrastructure": "Infrastructure", "/services": "Services",
                "/incidents": "Incidents", "/recovery": "Recovery", "/pilots": "Governance"}

STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f7f8f5;color:#18322f;font:16px/1.55 system-ui}
header{background:#16332f;color:white;padding:1rem clamp(1rem,4vw,4rem);display:flex;gap:1.5rem;align-items:center;flex-wrap:wrap}
header strong{letter-spacing:.14em}header a{color:#dcfff0}nav{display:flex;gap:.35rem;flex-wrap:wrap;background:#e4ebe5;padding:.6rem clamp(1rem,4vw,4rem)}
nav a{padding:.38rem .7rem;color:#22423d;text-decoration:none;border-radius:.3rem}nav a[aria-current]{background:#214e43;color:white}
main{max-width:74rem;padding:1.5rem clamp(1rem,4vw,4rem) 4rem;margin:auto;overflow-wrap:anywhere}
h1{font-size:clamp(2rem,5vw,3rem);letter-spacing:-.045em;margin:.4em 0}h2{font-size:1.35rem}
section,details{background:white;border:1px solid #c8d4cc;border-radius:.55rem;padding:1rem;margin:1rem 0;overflow-x:auto}
table{border-collapse:collapse}td,th{padding:.5rem;text-align:left;border-bottom:1px solid #bccdc4}
a{color:#075c4b}a:hover{text-decoration:underline}label{display:block;margin:.6rem 0}
input,select,textarea,button{font:inherit;max-width:100%;padding:.45rem .65rem;border:1px solid #859f93;border-radius:.35rem}
button,.primary{background:#185647;color:white;cursor:pointer;padding:.55rem .9rem;border-radius:.35rem}
:focus-visible{outline:3px solid #ce7700;outline-offset:3px}pre{white-space:pre-wrap;overflow-wrap:anywhere}
.decision{display:inline-block;padding:.25rem .75rem;border-radius:.4rem;margin:.1rem 0;background:#ebeee5}
.PASS{background:#d6efe3;color:#14523e}.BLOCK{background:#fae0dc;color:#882f24}.INCOMPLETE,.REVIEW{background:#fff0c9;color:#67490c}
.bb-setup fieldset{border:1px solid #c8d4cc;border-radius:.5rem;padding:.75rem 1rem;min-width:0}.bb-setup legend{font-weight:650}.bb-setup form{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,18rem),1fr));gap:1rem;align-items:start}.bb-setup button{grid-column:1/-1;justify-self:start}.bb-setup input:not([type=radio]){width:100%}
.pickers{display:flex;flex-wrap:wrap;gap:.5rem}.pick{position:relative;background:#185647;color:white;padding:.55rem 1rem;border-radius:.35rem;cursor:pointer}.pick:focus-within{outline:3px solid #ce7700}.pick input{position:absolute;opacity:0;inset:0;width:100%;height:100%;cursor:pointer}
.review-grid{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:1rem;align-items:start}.issue-table{overflow:auto;max-height:34rem;background:white}.issue-table table{width:100%;font-size:.9rem}.issue-table thead{position:sticky;top:0;background:#e4ebe5}.issue-table tr.selected{background:#d9eee4}.issue-detail{background:white;padding:1rem;border:1px solid #c8d4cc;border-radius:.55rem}.issue-detail h3{margin-top:0}.issue-detail dl{margin:0}.issue-detail dt{font-weight:600;margin-top:.65rem}.issue-detail dd{margin:0}
@media(max-width:720px){.review-grid{grid-template-columns:minmax(0,1fr)}.issue-table{max-height:18rem}}

header{background:#17353e;gap:1rem}header a{margin-left:auto}
nav[aria-label=Workspace]{background:white;border-bottom:1px solid #ccdade;gap:.2rem}
nav[aria-label=Workspace] a:hover{background:#e5f0ee;color:#163b35}
nav[aria-label=Workspace] a[aria-current]{background:#dceee8;color:#154c40;font-weight:650}
.service-card h3 a{font-size:1.3rem}.service-card .actions{margin-bottom:0}
li{margin:.4rem 0}summary{cursor:pointer;font-weight:600}code{overflow-wrap:anywhere}
"""


WORKSPACE_JS = b"""
const verify = document.querySelector('#verify-tools');
if (verify) {
    verify.hidden = false;
    const output = document.querySelector('#tool-result');
    verify.form.addEventListener('change', () => output.textContent = '');
    verify.addEventListener('click', async () => {
        const fields = new URLSearchParams({csrf:verify.form.elements.csrf.value});
        for (const box of verify.form.querySelectorAll('[name=checks]:checked')) fields.append('checks',box.value);
        verify.disabled = true;
        output.textContent = 'Checking installed versions and local prerequisites...';
        try {
            const response = await fetch('/scans/readiness',{method:'POST',body:fields});
            if (!response.ok) throw Error();
            output.textContent = Object.entries(await response.json()).map(([k,v]) => k+' - '+v).join(' | ');
        } catch { output.textContent = 'Could not verify tools. Select checks and retry.'; }
        finally { verify.disabled = false; }
    });
}
const destination = document.querySelector('#team-destination');
if (destination) {
    const setupForm = destination.closest('form');
    const updateSetup = () => {
        destination.hidden = setupForm.elements.mode.value !== 'team';
        document.querySelector('#model-settings').hidden = !setupForm.elements.provider.value;
    };
    setupForm.addEventListener('change', updateSetup);
    updateSetup();
}
document.addEventListener('change', event => {
    const input = event.target;
    if (!input.matches('.pick input') || !input.files.length) return;
    const form = input.form;
    for (const other of form.querySelectorAll('.pick input')) {
        if (other !== input) other.value = '';
    }
    form.elements.source.value = '';
    const file = input.files[0];
    document.querySelector('#selection').textContent = input.name === 'folder'
        ? file.webkitRelativePath.split('/')[0] + ' (' + input.files.length + ' files)'
        : file.name;
});
document.addEventListener('input', event => {
    if (!event.target.matches('input[name=source]') || !event.target.value) return;
    for (const other of event.target.form.querySelectorAll('.pick input')) other.value = '';
    document.querySelector('#selection').textContent = 'Using the local path.';
});
for (const form of document.querySelectorAll('form[enctype="multipart/form-data"]')) {
    form.addEventListener('formdata', event => {
        const files = form.elements.folder.files;
        if (!files.length) return;
        event.formData.delete('folder');
        for (const file of files) event.formData.append('folder', file, file.webkitRelativePath);
    });
}
document.addEventListener('submit', async event => {
    const form = event.target;
    const status = document.querySelector('#working');
    status.hidden = false;
    if (!form.elements.scan_request) return;
    event.preventDefault();
    if (form.dataset.busy) return;
    form.dataset.busy = '1';
    const request = form.elements.scan_request.value;
    status.textContent = 'Receiving input and discovering targets...';
    const timer = setInterval(async () => {
        try {
            const response = await fetch('/scans/progress?id=' + encodeURIComponent(request));
            const stage = await response.json();
            if (stage && form.dataset.busy) status.textContent = stage;
        } catch { /* The scan POST reports terminal errors. */ }
    }, 800);
    try {
        const data = new FormData(form);
        const body = form.enctype === 'multipart/form-data' ? data : new URLSearchParams(data);
        const result = await fetch(form.action, {method:'POST', body, headers:{Accept:'application/json'}});
        if (result.ok) { location.assign((await result.json()).location); return; }
        const doc = new DOMParser().parseFromString(await result.text(), 'text/html');
        status.textContent = doc.querySelector('main')?.textContent || 'Scan failed. Check the input and retry.';
    } catch { status.textContent = 'Connection lost. Check saved scans before retrying.'; }
    finally { clearInterval(timer); delete form.dataset.busy; }
});
window.addEventListener('pageshow',()=>document.querySelector('#working').hidden=true);
"""


def html(title, content):
    return "200 OK", "text/html", page(title, content)


def form(csrf, fields, label, path=""):
    return (f'<form action="{h(path)}" method="post"><input type="hidden" name="csrf" value="{h(csrf)}">'
            f'{fields}<button>{h(label)}</button></form>')


def read_form(env, csrf):
    size = int(env.get("CONTENT_LENGTH") or 0)
    if not 0 < size <= 65536:
        raise ValueError("Invalid form size. Reopen the form.")
    data = parse_qs(env["wsgi.input"].read(size).decode(), keep_blank_values=True)
    if not hmac.compare_digest(data.get("csrf", [""])[0], csrf):
        raise Denied("Reopen the page and submit the current form.")
    return data


def field(data, key):
    return data.get(key, [""])[0]


def setup(operator=True):
    if not operator:
        return "<p>Your project owner or team operator can issue a personal token and grant access to your project.</p>"
    return ('<details open><summary>Set up team access</summary><p>On the host using the same team database, '
            'the operator runs these commands once. If using a custom database, set PRISM_TEAM_DB in that shell. Replace the sample names with your own.</p>'
            '<pre>prism-team person alice\nprism-team project release widget example/widget\n'
            'prism-team grant release widget alice owner</pre><p>The first command prints a personal token. '
            'Give it privately to Alice. Running it again rotates her token. For another reviewer, create their '
            'personal token and grant the reviewer role on this project.</p></details>')


class Workspace(Site):
    def __init__(self, team, url):
        self.team, self.url = team, url
        if team is not None:
            super().__init__(team, url, Operations(team))
        self.lock = threading.Lock()
        self.sessions = {}
        self.team_only = False
        self.launch_key = secrets.token_urlsafe(32)
        self.cookie = "prism_session_" + str(urlsplit(url).port)

    def __call__(self, env, start):
        cookies = SimpleCookie()
        try:
            cookies.load(env.get("HTTP_COOKIE", ""))
        except CookieError:
            pass
        def fresh():
            return dict(csrf=secrets.token_urlsafe(32), expires=time.monotonic()+43200)

        with self.lock:
            for key in list(self.sessions):
                if self.sessions[key]["expires"] < time.monotonic():
                    del self.sessions[key]
            sid = cookies[self.cookie].value if self.cookie in cookies else ""
            if sid not in self.sessions:
                sid = secrets.token_urlsafe(32)
                self.sessions[sid] = fresh()
            session = self.sessions[sid]

        def rotate():
            nonlocal sid
            with self.lock:
                old = self.sessions.pop(sid, {})
                sid = secrets.token_urlsafe(32)
                self.sessions[sid] = fresh()
                self.sessions[sid].update({k:v for k,v in old.items() if k in ("local","token","project")})
                if old.get("local") and "blackbox" in old:
                    self.sessions[sid]["blackbox"] = {k: old["blackbox"][k] for k in
                        ("mode","origin","workspace","project","repository","provider","model") if k in old["blackbox"]}
                return self.sessions[sid]
        env["prism.session"], env["prism.rotate"] = session, rotate
        def headers(status, pairs):
            pairs = [(k,v) for k,v in pairs if k != "WWW-Authenticate"]
            pairs = [(k,v+"; script-src 'self'; connect-src 'self'" if k=="Content-Security-Policy" else v) for k,v in pairs]
            secure = "; Secure" if self.url.startswith("https://") else ""
            return start(status, pairs+[("Set-Cookie", f"{self.cookie}={sid}; Path=/; HttpOnly; SameSite=Strict{secure}")])
        def shell(title, content):
            path = env["PATH_INFO"]
            current = {"/r":"/reviews","/s":"/services","/i":"/incidents"}.get("/"+path.split("/")[1],"/"+path.split("/")[1])
            if path == "/blackbox/setup":
                current = path
            nav = navigation.sidebar(current, DESTINATIONS, session.get("local"), env.get("prism.project"))
            context = env.get("prism.context","Private operator" if session.get("local") else "Guest")
            return (f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
                    f'<title>{h(title)} · PRISM</title><style>{STYLE}{presentation.STYLE}{navigation.STYLE}</style><a class="skip-main" href="#workspace-main">Skip to content</a><header class="workspace-bar"><strong>PRISM</strong>'
                    f'<span>{h(context)}</span><a href="/signin">Team access</a></header><div class="workspace-layout">{nav}'
                    f'<main id="workspace-main"><h1>{h(title)}</h1><p id="working" role="status" hidden>Working…</p>{content}</main></div><script defer src="/workspace.js"></script></html>').encode()
        mark = page_shell.set(shell)
        try:
            return super().__call__(env,headers)
        finally:
            page_shell.reset(mark)

    def route(self, env):
        path, method = env["PATH_INFO"], env["REQUEST_METHOD"]
        if env.get("HTTP_HOST") != urlsplit(self.url).netloc or env.get("HTTP_ORIGIN",self.url)!=self.url:
            raise Denied("Open the address printed by the local PRISM launcher.")
        if path == "/collector" and self.team is not None:
            return super().route(env)
        sess = env["prism.session"]
        csrf = sess["csrf"]
        query = parse_qs(env.get("QUERY_STRING",""))
        if method not in ("POST","GET"):
            return "405 Method Not Allowed","text/plain",b"Use GET or POST."
        if method=="GET" and path=="/workspace.js":
            return "200 OK","application/javascript",WORKSPACE_JS
        if method=="GET" and path=="/_stcore/health":
            return "200 OK","text/plain",b"ok"
        if method=="GET" and path=="/readyz":
            from prism.team.schedules import worker_status
            if self.team is None:
                return "503 Service Unavailable","text/plain",b"Team database unavailable"
            with transaction(self.team.path) as db:
                state = worker_status(db,self.sentinel.clock())
            return ("200 OK" if state.startswith("Shared worker running") else "503 Service Unavailable",
                    "text/plain", state.encode())
        if method=="GET" and path=="/_open":
            if self.team_only:
                raise Denied("Private scanning is available on the operator computer using prism ui.")
            if not secrets.compare_digest(field(query,"key"),self.launch_key):
                raise Denied("Use the private link from the operator terminal.")
            env["prism.rotate"]()["local"] = True
            return redirect("/?"+urlencode({"run":field(query,"run")}) if field(query,"run") else "/")
        token = credential(env) if env.get("HTTP_AUTHORIZATION") else sess.get("token")
        projects = []
        if token and self.team is None:
            raise ValueError("The team database is unavailable. Restart prism ui --db PATH with a readable and writable team database.")
        if token:
            with transaction(self.team.path) as db:
                try:
                    actor = self.team.authenticate(db,token)
                except Denied:
                    sess.pop("token",None)
                    raise
                projects = list(db.execute("SELECT m.w,m.p,m.role,p.repo FROM members m JOIN projects p USING(w,p) "
                                           "WHERE actor=? AND role IN ('owner','reviewer','uploader') ORDER BY w,p",(actor,)))
            env["HTTP_AUTHORIZATION"]="Bearer "+token
            active = next((p for p in projects if [p["w"],p["p"]]==sess.get("project")), next(iter(projects),None))
            # Direct bookmarks may belong to another project the reviewer can open.
            detail = re.fullmatch(r"/(r|s|i|pilots|recovery/plans|recovery/runs)/([0-9a-f]{32})(?:/.*)?",path)
            if detail:
                tables = {"r":"reports","s":"deployments","i":"incidents","pilots":"pilots","recovery/plans":"recovery_plans",
                          "recovery/runs":"recovery_reports t JOIN recovery_plans p ON t.plan=p.id"}
                key = "t.id" if detail[1]=="recovery/runs" else "id"
                with transaction(self.team.path) as db:
                    scoped = db.execute(f"SELECT w,p FROM {tables[detail[1]]} WHERE {key}=?",(detail[2],)).fetchone()
                active = next((p for p in projects if scoped and (p["w"],p["p"])==tuple(scoped)),active)
            if detail and active:
                sess["project"]=[active["w"],active["p"]]
            env["prism.actor"] = actor
            env["prism.project"] = active
            env["prism.context"] = actor + (f' · {active["w"]} / {active["p"]} · {active["role"]}' if active else " · no project grant")
        if self.team is None and path=="/signin":
            return html("Team storage unavailable","Restart with <code>prism ui --db PATH</code> pointing to your writable team database.")
        if path=="/signin":
            if method=="POST":
                data=read_form(env,csrf)
                if field(data,"verb")=="logout":
                    env["prism.rotate"]().pop("token",None)
                elif field(data,"project"):
                    selected=next((p for p in projects if f'{p["w"]}/{p["p"]}'==field(data,"project")),None)
                    if not selected: raise Denied("Project unavailable.")
                    sess["project"]=[selected["w"],selected["p"]]
                else:
                    personal=field(data,"token")
                    with transaction(self.team.path) as db: self.team.authenticate(db,personal)
                    env["prism.rotate"]()["token"]=personal
                    return redirect(sess.pop("return_path","/"))
                return redirect("/")
            if token:
                options="".join('<option '+('selected' if p==env.get("prism.project") else '')+
                                f'>{h(p["w"])}/{h(p["p"])}</option>' for p in projects)
                return html("Team access", (form(csrf,f'<label>Workspace / project <select name="project">{options}</select></label>',"Open project") if projects else setup(env["prism.session"].get("local")))+
                            form(csrf,'<input type="hidden" name="verb" value="logout">',"Sign out"))
            return html("Sign in",form(csrf,'<label>Personal team token <input type="password" required name="token" autocomplete="current-password"></label>',"Sign in")+setup(env["prism.session"].get("local")))
        if path == "/members" and not token and method=="GET":
            sess["return_path"] = "/members?" + urlencode({k:field(query,k) for k in ("workspace","project")})
            return redirect("/signin")
        if path == "/members":
            from .members import route as members
            return members(self, env, token)
        if path in ("/services/register","/recovery/register","/pilots/register"):
            from .registration import register
            return register(self,env,token,path.split("/")[1])
        if self.team_only and path=="/scans":
            return html("Private scans","Run <code>prism ui --port 0</code> on your computer to choose a folder or ZIP. <a href='/reviews'>Open shared release reviews</a>.")
        if path == "/blackbox/setup":
            from .blackbox import setup as blackbox_setup
            return blackbox_setup(env)
        if method=="GET" and path=="/":
            if field(query,"run"):
                rid=field(query,"run")
                if not re.fullmatch("[0-9a-f]{32}",rid): raise ValueError("Invalid run ID.")
                return redirect("/scans/"+rid)
            from .blackbox import guide, settings_form
            local = sess.get("local")
            project = env.get("prism.project")
            if local:
                title = "Pre-deployment review"
                intro = "Scan a repository, verify a correction, and choose which evidence to share."
                action = ('<a class="primary" href="/scans">Start a local scan</a>' if sess.get("blackbox")
                          else '<a class="primary" href="#scan-setup">Configure your first scan</a>')
            elif project:
                title = f'{h(project["w"])} / {h(project["p"])}'
                intro = "Review shared releases and check the health of deployed services."
                link, label = {"owner":("/services","Manage project services"),
                               "uploader":("/reviews","Open release reviews"),
                               "reviewer":("/reviews","Review shared releases")}[project["role"]]
                action = f'<a class="primary" href="{link}">{label}</a>'
            else:
                title = "Team workspace"
                intro = "Sign in with your project token to open shared reports and service evidence."
                action = '<a class="primary" href="/signin">Open team access</a>'
            content = f'<section class="home-intro"><div><h2>{title}</h2><p>{intro}</p></div>{action}</section>'
            if local and not sess.get("blackbox"):
                content += '<section id="scan-setup" class="bb-setup"><h2>Set up BLACKBOX</h2>' + settings_form(sess) + '</section>'
            content += navigation.tasks(local, project)
            if local:
                content += '<details><summary>First scan guide</summary>' + guide() + '</details>'
                content += '<section><h2>Private scans</h2>' + self.local_history(5) + '</section>'
            content += '<section><h2>Shared project</h2>'
            if not token:
                content += '<a href="/signin">Sign in with a personal token</a>'+setup(local)
            else:
                content+="<h3>Recent shared reviews</h3>"+self.index("/reviews",env,token,limit=5)
                recent_sections = []
                for destination in ("/services","/incidents","/recovery","/pilots"):
                    recent=self.index(destination,env,token,limit=3,show_empty=False)
                    if recent:
                        recent_sections.append(f"<h3>{DESTINATIONS[destination]}</h3>" + recent)
                if recent_sections:
                    content += "<details><summary>Recent service and operations records</summary>" + "".join(recent_sections) + "</details>"
            if token and active:
                from prism.team.schedules import worker_status
                with transaction(self.team.path) as db:
                    status = worker_status(db,self.sentinel.clock())
                content+=f'<p>{h(status)}</p>'
            if self.team_only:
                content+=f'<p>Team evidence is stored on this host. Teammates sign in at <a href="/signin">{h(self.url)}/signin</a>.</p>'
            elif sess.get("local"):
                from prism.storage.runs import home
                dest = sess.get("blackbox",{}).get("origin") or os.environ.get("PRISM_TEAM_URL")
                content+=f'<p>Private scan storage: {h(home())}. Team address: {h(dest or "No hosted destination selected")}.</p>'
            if os.environ.get("PRISM_PRACTICE") == "1":
                content = "<p><strong>Practice demo · separate local storage</strong></p>" + content
            return html("Overview",content + "</section>")
        if path=="/scans/readiness" and method=="POST":
            if not sess.get("local"): raise Denied("Private operator access required.")
            data=read_form(env,csrf)
            from prism.scan.coordinator import CHECK_IDS
            from .readiness import verify
            checks=list(dict.fromkeys(data.get("checks",[])))
            if not checks or set(checks)-set(CHECK_IDS): raise ValueError("Select supported checks.")
            return "200 OK","application/json",json.dumps(verify(checks)).encode()
        if path=="/scans/progress" and method=="GET":
            if not sess.get("local"): raise Denied("Private operator access required.")
            state=sess.get("scan_progress", {})
            message=state.get("stage") if state.get("id")==field(query,"id") else None
            return "200 OK","application/json",json.dumps(message).encode()
        if path.startswith("/scans") or path=="/infrastructure" and (method=="POST" or sess.get("local")):
            if not sess.get("local"): raise Denied("For a private scan, open the private link printed by prism ui on the operator machine.")
            from .local import route
            return route(self,env,token)
        if path in DESTINATIONS and method=="GET":
            return html(DESTINATIONS[path],self.index(path,env,token))
        if not token:
            if method=="GET":
                if re.fullmatch(r"/(?:r|i|s|recovery/(?:plans|runs))/[a-f0-9]{32}(?:/[a-z0-9.]+)?",path):
                    sess["return_path"] = path
                elif re.fullmatch(r"/pilots/[0-9a-f]{32}(?:/audit|/(?:evidence|reviews)/[0-9a-f]{32}(?:\.json)?)?",path):
                    sess["return_path"] = path
                return "401 Unauthorized","text/html",page("Team sign-in required",'<a href="/signin">Sign in to open this shared record</a>'+setup(env["prism.session"].get("local")))
            raise Denied("Sign in before submitting this action.")
        return super().route(env)

    def local_history(self,limit=None):
        rows=service.list_runs()[:limit]
        return "<ul>"+''.join(f'<li><a href="/scans/{h(r["run_id"])}">{h(r["decision"])} · {h(r["created"])} · {h(r["run_id"])}</a></li>' for r in rows)+"</ul>" if rows else "<p>No private scans saved yet.</p>"

    def index(self,path,env,token,limit=None,show_empty=True):
        if not token: return '<p><a href="/signin">Sign in to open your project</a></p>'+setup(env["prism.session"].get("local"))
        project=env.get("prism.project")
        if not project and not show_empty: return ""
        if not project: return "<p>Ask the operator for a project grant.</p>"+setup(env["prism.session"].get("local"))
        w,p=project["w"],project["p"]
        with transaction(self.team.path) as db:
            self.team.access(db,token,w,p)
            if path in ("/reviews","/infrastructure"):
                rows=db.execute("SELECT id,body,uploaded FROM reports WHERE w=? AND p=? ORDER BY uploaded DESC",(w,p))
                links=[]
                for r in rows:
                    d=json.loads(r["body"])
                    if path=="/reviews" or "infrastructure" in d:
                        links.append(f'<a href="/r/{r["id"]}">{h(d["decision"])} · {h(r["id"])}</a> · {h(r["uploaded"])}')
                hint="Preview a private scan and approve sharing with this project."
            elif path=="/services":
                rows=db.execute("SELECT * FROM deployments WHERE w=? AND p=? AND current=1 ORDER BY environment,service",(w,p))
                links = []
                for row in rows:
                    url = f'/s/{row["id"]}'
                    service_name = h(row["service"])
                    links.append(
                        f'<section class="service-card"><p class="context">{h(row["environment"])}</p>'
                        f'<h3><a href="{url}/saved" aria-label="{service_name} · saved evidence">{service_name}</a></h3>'
                        + self.sentinel.health(db,row)
                        + f'<div class="actions"><a href="{url}/saved">Saved evidence</a>'
                        f'<a href="{url}">Open and observe</a><a href="{url}/connections">Connect monitoring endpoint</a><a href="{url}/schedules">Collection schedules</a></div></section>'
                    )
                hint="A project owner registers a deployment and permitted sources with prism-team register-service CONFIG.json."
            elif path=="/incidents":
                rows=db.execute("SELECT * FROM incidents WHERE w=? AND p=? ORDER BY closed_time IS NOT NULL, opened",(w,p))
                from prism.team.monitoring import utc
                def age(row):
                    end=utc(row["closed_time"]) if row["closed_time"] else self.sentinel.clock()
                    minutes=max(0,int((end-utc(row["opened"])).total_seconds()//60))
                    return f"{minutes//1440} d {(minutes//60)%24} h" if minutes>=1440 else f"{minutes//60} h {minutes%60} min"
                links=[f'<a href="/i/{r["id"]}">{h(r["resource"])} · {h(r["symptom"])}</a> · {h(r["service"])} · {h(r["environment"])} · {h(r["owner"])} · {age(r)} · opened {h(r["opened"])} · {"closed" if r["closed_time"] else "open"}' for r in rows]
                hint="Open a registered service to observe its operational conditions."
            elif path=="/pilots":
                rows=db.execute("SELECT id,workload FROM pilots WHERE w=? AND p=? ORDER BY workload",(w,p))
                links=[f'<a href="/pilots/{r["id"]}">{h(r["workload"])}</a>' for r in rows]
                hint="Register a workload with prism-team register-pilot."
            else:
                rows=db.execute("SELECT * FROM recovery_plans WHERE w=? AND p=? ORDER BY workload,version DESC",(w,p))
                links=[f'<a href="/recovery/plans/{r["id"]}">{h(r["workload"])} v{r["version"]}</a> · {"approved" if r["approved"] else "awaiting approval"}' for r in rows]
                hint=f"Register a plan with prism-team register-recovery-plan {w} {p} PLAN.json DATA.json."
        start=""
        if limit is None and project["role"]=="owner" and path in ("/services","/recovery","/pilots"):
            label={"/services":"Register a service","/recovery":"Register a recovery plan","/pilots":"Register a pilot workload"}[path]
            start=f'<p><a class="primary" href="{path}/register">{label}</a></p>'
        if links:
            if path == "/services":
                return start + '<div class="monitor">' + "".join(links[:limit]) + '</div>'
            return start+"<ul>"+"".join(f"<li>{item}</li>" for item in links[:limit])+"</ul>"
        if not show_empty:
            return ""
        if project["role"]!="owner" and path in ("/pilots","/recovery","/services"):
            hint="Ask your project owner to register the first record here."
        return start+f"<p>No {h(DESTINATIONS[path].lower())} records in this project.</p><p>{h(hint)}</p>"


class WorkspaceServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class PrivateLog(WSGIRequestHandler):
    def log_request(self, code="-", size="-"):
        # Query parameters can contain the operator bootstrap capability.
        self.log_message("%s %s",self.path.split("?")[0],code)


def serve(port, run, no_browser, db):
    if not 0 <= port <= 65535:
        raise ValueError("Choose a port between 1 and 65535 or use 0 for an available port.")
    url=f"http://127.0.0.1:{port}"
    try:
        site=Workspace(Team(db),url)
    except (OSError,sqlite3.Error):
        print("Team storage unavailable. Private scans are available. Check permissions or restart with --db PATH.",flush=True)
        site=Workspace(None,url)
    try:
        server=make_server("127.0.0.1",port,site,server_class=WorkspaceServer,handler_class=PrivateLog)
    except OSError as error:
        requested=url+"/"+("?run="+run if run else "")
        alternate=8501 if port==65535 else port+1
        raise ValueError(f"Cannot start the workspace at {requested}: {error}. Try prism ui --port {alternate} on a loopback-capable host.") from error
    with server:
        if port==0:
            url=f"http://127.0.0.1:{server.server_port}"
            site.url=url
            site.cookie=f"prism_session_{server.server_port}"
        link=url+"/_open?"+urlencode({"key":site.launch_key,**({"run":run} if run else {})})
        print("PRISM UI: "+url+"/"+("?run="+run if run else "")+"\nPrivate operator link: "+link,flush=True)
        if not no_browser: webbrowser.open(link)
        try: server.serve_forever()
        except KeyboardInterrupt: pass
    return 0
