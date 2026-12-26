"""Server-rendered project views, forms and revision-specific exports."""
import hashlib
import hmac
import json
import re
from urllib.parse import parse_qs

from ..store import Denied
from ..web import h,page
from . import pdf
from .orders import check,encoded


def listing(service,token):
    plans=service.list_plans(token)
    items="".join(f'<li><a href="/recovery/plans/{p["id"]}">{h(p["w"])}/{h(p["p"])} · {h(p["workload"])} '
                  f'v{p["version"]}</a> · {"approved" if p["approved"] else "awaiting approval"}</li>' for p in plans)
    if not items:
        return "<section><h2>Recovery plans</h2><p>No recovery plans are visible to you.</p></section>"
    return "<section><h2>Recovery plans</h2><ul>"+items+"</ul></section>"


def button(csrf,verb,label,fields=""):
    return (f'<form method="post"><input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="verb" value="{verb}">{fields}<button>{label}</button></form>')


def backup_fields(labels):
    options="".join(f'<option>{h(k)}</option>' for k in labels)
    return (f'<label>Backup <select name="backup">{options}</select></label> '
            '<label>Simulated validated availability (UTC) <input type="datetime-local" step="1" name="available"></label> ')


def redirect(path):
    return "303 See Other","text/plain",b"",[("Location",path)]


def route(site,token,path,method,env):
    db=site.recovery
    match=re.fullmatch(r"/recovery/(plans|runs)/([a-f0-9]{32})(?:/([12])(?:\.(json|pdf))?)?",path)
    if not match:
        return "404 Not Found","text/html",page("Recovery view unavailable","")
    section,id,rev,fmt=match.groups()
    csrf=hmac.new(token.encode(),path.encode(),hashlib.sha256).hexdigest()
    form={}
    if method=="POST":
        size=int(env.get("CONTENT_LENGTH") or 0)
        check(0<size<=4096,"Invalid recovery form size.")
        params=parse_qs(env["wsgi.input"].read(size).decode(),keep_blank_values=True,strict_parsing=True)
        check(all(len(v)==1 for v in params.values()),"Duplicate form fields.")
        form={k:v[0] for k,v in params.items()}
        for name in ("interrupted","available"):
            if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d)?",form.get(name,"")):
                form[name]+="Z"
        if env.get("HTTP_ORIGIN",site.url)!=site.url or not hmac.compare_digest(csrf,form.get("csrf","")):
            raise Denied("Recovery confirmation unavailable.")
    else:
        check(method=="GET","Unsupported recovery operation.")
    if section=="plans":
        plan,actor,role,approved,labels,reports=db.plan_view(token,id)
        check(not rev,"Unknown plan route.")
        if method=="POST":
            if form["verb"]=="approve":
                db.approve(token,id)
                return redirect(path)
            check(form["verb"]=="run","Unknown plan operation.")
            rid=db.start(token,id,form["type"],form["backup"],form["interrupted"],form["available"],
                         form.get("skip")!="yes",incident=form.get("incident") or None)
            return redirect("/recovery/runs/"+rid)
        text=f'<p>Plan ID {id} · {"approved "+h(approved) if approved else "awaiting approval"}</p><pre>{h(json.dumps(plan,indent=2))}</pre>'
        if not approved and actor==plan["approver"] and role in ("owner","reviewer"):
            text+=button(csrf,"approve","Approve plan version")
        if approved and actor in plan["operators"]:
            from ..store import transaction
            with transaction(site.team.path) as conn:
                scope,_,_=db.plan(conn,token,id)
                incidents=conn.execute("SELECT id,resource,symptom,owner FROM incidents WHERE w=? AND p=? ORDER BY opened DESC",
                                       (scope["w"],scope["p"])).fetchall()
            choices="".join(f'<option value="{i["id"]}">{h(i["resource"])} · {h(i["symptom"])} · {h(i["owner"])}</option>' for i in incidents)
            fields=('<label>Run type <select name="type"><option>drill</option><option>incident</option></select></label> '
                    f'<label>Linked incident <select name="incident"><option value="">None (drill)</option>{choices}</select></label> '
                    '<label>Simulated interruption (UTC) <input type="datetime-local" step="1" name="interrupted" required></label> '
                    +backup_fields(labels)+'<label><input name="skip" type="checkbox" value="yes"> Omit application validation</label> ')
            text+=button(csrf,"run","Restore and record run",fields)
        text+="<section><h2>Runs</h2>"+"".join(f'<p><a href="/recovery/runs/{r}">{r}</a></p>' for r in reports)+"</section>"
        return "200 OK","text/html",page(f'Recovery plan · {plan["workload"]} v{plan["version"]}',text)

    r=db.read(token,id,int(rev) if rev else None)
    plan,actor,role,_,labels,_=db.plan_view(token,r["plan_id"])
    if method=="POST":
        check(not rev,"Historical revisions are read-only.")
        if form["verb"]=="review":
            db.review(token,id,form["handback"],form.get("owner",""))
            return redirect(path)
        check(form["verb"]=="retest" and r["corrective_action"],"No corrective action to retest.")
        rid=db.start(token,r["plan_id"],"drill",form["backup"],r["simulated"]["interrupted_at"],form["available"],
                     action=r["corrective_action"]["id"])
        return redirect("/recovery/runs/"+rid)
    if fmt:
        raw=encoded(r) if fmt=="json" else pdf.render(r)
        return ("200 OK","application/json" if fmt=="json" else "application/pdf",raw,
                [("Content-Disposition",f'attachment; filename="recovery-{id}-r{rev}.{fmt}"')])
    base="/recovery/runs/"+id
    pinned=f'{base}/{r["revision"]}'
    text=(f'<p>{h(r["workspace"])}/{h(r["project"])} · {h(r["type"])} · revision {r["revision"]}</p>'
          f'<p><a href="/recovery/plans/{r["plan_id"]}">{h(plan["workload"])} plan v{plan["version"]}</a> · '
          f'operator {h(r["operator"])} · reviewer {h(r["reviewer"] or "pending")} · handback {h(r["handback"])}</p>')
    if r["incident"]:
        text+=f'<p><a href="/i/{r["incident"]}">Phase 7 incident {r["incident"]}</a></p>'
    for key in ("rto","rpo"):
        o=r[key]
        measured="unverified" if o["observed_minutes"] is None else f'{o["observed_minutes"]:g} min'
        text+=f'<p><strong>{key.upper()} {o["outcome"]}</strong> · observed {measured} · target {o["target_minutes"]} min</p>'
    text+=('<h2>Simulated UTC timeline</h2><pre>'+h(json.dumps(r["simulated"],indent=2))+"</pre>"
           "<h2>Actual restore and application evidence</h2><pre>"+h(json.dumps(r["execution"],indent=2))+"</pre>"
           f'<p><a href="{pinned}.pdf">Download PDF</a> · <a href="{pinned}.json">Download JSON</a> · '
           f'<a href="{base}/1">Execution revision 1</a></p>')
    if not rev and r["revision"]==1 and role in ("reviewer","owner"):
        text+=button(csrf,"review","Save review",'<label>Handback <select name="handback"><option>hold</option>'
                     '<option>return</option></select></label> <label>Follow-up owner for missed objectives '
                     '<input name="owner"></label> ')
    if r["retest_of"]:
        original=db.original(token,id)
        text+=f'<p>Retest of corrective action {h(r["retest_of"])} · <a href="/recovery/runs/{h(original)}">Original recovery report</a></p>' 
    action=r["corrective_action"]
    if action:
        links=db.links(token,id)
        text+=f'<h2>Corrective action</h2><p>{action["id"]} · {h(", ".join(action["objectives"]).upper())} · owner {h(action["owner"])}</p>'
        for link in links:
            if link["retest"]:
                text+=f'<p><a href="/recovery/runs/{link["retest"]}">Retest {link["retest"]}</a></p>'
        if links and links[0]["resolved_by"]:
            text+=f'<p>Action resolved by reviewed retest {links[0]["resolved_by"]}</p>'
        elif not rev and actor in plan["operators"]:
            text+=button(csrf,"retest","Run linked retest",backup_fields(labels))
    return "200 OK","text/html",page("Recovery report "+id,text)
