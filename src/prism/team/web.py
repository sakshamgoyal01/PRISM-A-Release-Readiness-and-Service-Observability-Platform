"""Local review site. Each request authenticates against current project membership."""
from contextvars import ContextVar

import base64
import binascii
import hashlib
import hmac
import json
import re
import sqlite3
from html import escape
from urllib.parse import parse_qs

from . import payload, presentation
from .store import Denied


def h(value):
    return escape(str(value), quote=True)


page_shell = ContextVar("prism_page_shell", default=None)


def page(title, content):
    if shell := page_shell.get():
        return shell(title, content)
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{h(title)} · PRISM</title><style>
body{{max-width:64rem;margin:3rem auto;padding:0 1rem;color:#172d34;background:#f6f8f7;font:1rem/1.55 system-ui}}
nav,section{{padding:1rem 0;border-bottom:1px solid #bdccca}} a{{color:#145a73}} h1,h2{{line-height:1.2}}
pre{{overflow:auto;background:white;padding:1rem}} code{{overflow-wrap:anywhere}} button,input{{font:inherit;padding:.35rem}}
{presentation.STYLE}</style><body class="team-page"><nav><a href="/">PRISM team review</a></nav><main><h1>{h(title)}</h1>{content}</main></body></html>""".encode()


def credential(env):
    auth = env.get("HTTP_AUTHORIZATION", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    if auth.startswith("Basic "):
        try:
            return base64.b64decode(auth[6:],validate=True).decode().split(":",1)[1]
        except (ValueError,IndexError,binascii.Error):
            pass
    raise Denied("Sign in using your personal team token as the password.")


class Site:
    def __init__(self, team, url, operations=None):
        from .sentinel import Sentinel
        from .pilot import Pilot
        self.pilot = Pilot(team)
        self.sentinel = Sentinel(team)
        from .recovery.store import Recovery
        self.recovery = Recovery(team)
        self.team, self.url, self.operations = team, payload.origin(url), operations

    def __call__(self, env, start):
        headers = [("Cache-Control","no-store"),("X-Content-Type-Options","nosniff"),
                   ("Referrer-Policy","same-origin"),("Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")]
        try:
            status, mime, body, *extra = self.route(env)
            if extra:
                headers.extend(extra[0])
        except Denied as e:
            status = "403 Forbidden" if env.get("HTTP_AUTHORIZATION") else "401 Unauthorized"
            if status.startswith("401"):
                headers.append(("WWW-Authenticate",'Basic realm="PRISM team", charset="UTF-8"'))
            mime,body = "text/html",page("Access unavailable",h(e))
        except sqlite3.Error:
            status,mime,body = "503 Service Unavailable","text/html",page("Team storage unavailable",
                "Check database permissions and available disk space, then reopen the saved page.")
        except OSError:
            status,mime,body = "503 Service Unavailable","text/html",page("Service unavailable","Check the team service or repository connection.")
        except (ValueError,KeyError,TypeError,UnicodeError) as e:
            status,mime,body = "400 Bad Request","text/html",page("Request declined",h(str(e)))
        start(status, headers + [("Content-Type", mime if mime=="application/pdf" else mime + "; charset=utf-8"), ("Content-Length",str(len(body)))])
        return [body]

    def route(self, env):
        token = credential(env)
        method, path = env["REQUEST_METHOD"], env["PATH_INFO"]
        if path == "/collector":
            from .worker import node_rpc
            return node_rpc(self,token,method,env)
        if path.startswith("/pilots/"):
            from .pilot_web import route
            return route(self,token,path,method,env)
        if path.startswith("/recovery/"):
            from .recovery.views import route
            return route(self,token,path,method,env)
        from . import schedules
        schedule = re.fullmatch(r"/s/([a-f0-9]{32})/(?:schedules|connections)",path)
        if schedule:
            return schedules.route(self,token,schedule[1],method,env)
        incident = re.fullmatch(r"/i/([a-f0-9]{32})",path)
        if incident:
            from .incidents import route
            return route(self,token,incident[1],method,env)
        service = re.fullmatch(r"/s/([a-f0-9]{32})(/saved|/refresh)?",path)
        if service:
            return self.sentinel.route(token,*service.groups(),method,env,self.url)
        if method == "GET" and path == "/":
            rows = self.team.list(token)
            listing = "".join(f'<li><a href="/r/{r["id"]}">{h(r["w"])}/{h(r["p"])} · {r["id"]}</a> '
                              f'from {h(r["actor"])}</li>' for r in rows)
            services = self.sentinel.listing(token)
            content = f"<ul>{listing}</ul>" if rows else "No shared reports."
            if services:
                content += f"<section><h2>SENTINEL services</h2><ul>{services}</ul></section>"
            else:
                content += "<section><h2>SENTINEL services</h2><p>No services are visible to you. A project owner can register a deployment with <code>prism-team register-service</code>.</p></section>"
            from .pilot_web import listing as pilot_listing
            content += pilot_listing(self,token)
            from .recovery.views import listing as recovery_listing
            return "200 OK","text/html",page("Shared reports",content+recovery_listing(self.recovery,token))
        if method == "POST":
            length = int(env.get("CONTENT_LENGTH") or 0)
            if not 0 < length <= 1024 * 1024:
                raise ValueError("Invalid request size.")
            raw = env["wsgi.input"].read(length)
            if path == "/reports":
                if (env.get("CONTENT_TYPE") != "application/json" or
                        env.get("HTTP_X_PRISM_APPROVAL") != payload.approval(self.url,raw)):
                    raise ValueError("Approve the exact preview for this destination.")
                return "201 Created","application/json",json.dumps({"id":self.team.upload(token,raw)}).encode()
        match = re.fullmatch(r"/r/([a-f0-9]{32})(/export|/action|/approvals)?",path)
        if not match:
            return "404 Not Found","text/html",page("Page unavailable","")
        rid, suffix = match.groups()
        r = self.team.read(token,rid)
        d = json.loads(r["body"])
        if method == "GET" and suffix == "/export":
            return "200 OK","application/json",r["body"]
        if method == "GET" and suffix == "/approvals":
            return "200 OK","application/json",json.dumps(self.team.approvals(token,rid)).encode()
        csrf = hmac.new(token.encode(), ("action/" + rid).encode(), hashlib.sha256).hexdigest()
        notice = ""
        if method == "POST" and suffix == "/action":
            values = parse_qs(raw.decode(), strict_parsing=True)
            if (env.get("HTTP_ORIGIN",self.url) != self.url or
                    not hmac.compare_digest(values.get("csrf",[""])[0],csrf)):
                raise Denied("Action confirmation unavailable.")
            if values.get("verb") == ["approve-change"]:
                self.team.approve_change(token, rid, values["change"][0])
            elif self.operations:
                outcome = self.operations.action(token,rid,{k:v[0] for k,v in values.items()})
                if outcome == "superseded":
                    notice = "<p role=status>This head was superseded. Use Refresh PR to inspect the current revision.</p>"
            else:
                raise ValueError("Unknown action.")
        elif method != "GET" or suffix:
            raise ValueError("Unsupported operation.")
        summary = notice + (f'<p>{h(r["w"])} / {h(r["p"])} · uploaded by {h(r["actor"])}</p>'
                   f'<section><h2>{h(d["decision"])}</h2><p>{h(d["rationale"])}</p>'
                   f'<p>Source run <code>{h(d["source_run"])}</code><br>Git revision '
                   f'<code>{h(d["revision"] or "unavailable")}</code><br>Snapshot <code>{h(d["snapshot"])}</code></p>'
                   f'<a href="/r/{rid}/export">Export approved JSON</a></section>')
        for item in self.team.handoffs(token,rid):
            summary+="<section><h2>Finding handoff</h2><dl>"
            for label,name in (("Assignee","owner"),("Rule","rule"),("File","file"),("Line","line"),("Image","image"),
                               ("Package","package"),("Package target","package_target"),("Package layer","package_layer"),("Installed","installed"),("Fixed version","fixed"),("Job","job"),("Correction","correction")):
                if item[name] or name=="owner":
                    summary+=f"<dt>{label}</dt><dd>{h(item[name] or 'Unassigned')}</dd>"
            summary+=f'<dt>Verify</dt><dd>Rescan the corrected revision against baseline {h(d["source_run"])} and review the disposition for {h(item["key"])}.</dd></dl></section>'
        summary += "<section><h2>Scan coverage</h2><ul>" + "".join(
            f'<li>{h(check["check"])} · {h(check["outcome"])} · {check["observations"]} observations</li>'
            for check in d["checks"]) + "</ul></section>"
        if "infrastructure" in d:
            from prism.infra.shared import changes
            from .store import transaction
            approvals = {entry["change"]: entry for entry in self.team.approvals(token, rid)}
            with transaction(self.team.path) as db:
                actor = self.team.authenticate(db, token)
                role = db.execute("SELECT role FROM members WHERE w=? AND p=? AND actor=?",
                                  (r["w"], r["p"], actor)).fetchone()[0]
            review = d["infrastructure"]
            summary += (f'<section><h2>Infrastructure changes</h2><p>{h(review["environment"])} · '
                        f'policy {h(review["policy_version"])} · plan <code>{h(review["revision"])}</code></p>')
            for key, item in changes(d):
                approved = approvals.get(key)
                status = (f'approved by {approved["actor"]} at {approved["approved_at"]}' if approved
                          else item["approval"])
                summary += (f'<h3>{h(item["resource"])}</h3><p>{h(item["action"])} · owner '
                            f'{h(item["owner"] or "unknown")} · {h(status)} · approver {h(item["approver"] or "none")}'
                            f'<br>{h(item["reason"] or "")}</p><pre>Drift {h(json.dumps(item["drift"], sort_keys=True))}</pre>')
                summary += f'<p>Change key <code>{h(key)}</code></p>'
                independent = review["environment"] != "production" or actor != r["actor"]
                if not approved and independent and actor == item["approver"] and role in ("owner", "reviewer"):
                    summary += (f'<form method="post" action="/r/{rid}/action"><input type="hidden" name="csrf" value="{csrf}">'
                                f'<input type="hidden" name="verb" value="approve-change"><input type="hidden" '
                                f'name="change" value="{key}"><button>Approve this change</button></form>')
            summary += f'<a href="/r/{rid}/approvals">Export approval history</a></section>'
        if self.operations:
            summary += self.operations.render(token,rid,csrf)
        return "200 OK","text/html",page("Report " + rid,summary)
