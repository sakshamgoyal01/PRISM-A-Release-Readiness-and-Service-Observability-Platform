"""Authenticated pilot operations; the server supplies time, scope and identity."""
import hashlib
import hmac
import json
import re
from urllib.parse import parse_qs
from uuid import uuid4

from .payload import encoded
from .pilot import EXERCISES,require
from .store import Denied
from .web import h,page


def html(title,text):
    return "200 OK","text/html",page(title,text)


def link(path,label):
    return f'<a href="{h(path)}">{h(label)}</a>'


def pretty(value):
    return "<pre>"+h(json.dumps(value,indent=2))+"</pre>"


def button(csrf,verb,label,fields=""):
    return (f'<form method="post"><input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="verb" value="{verb}">{fields}<button>{h(label)}</button></form>')


def listing(site,token):
    return "<section><h2>Pilot governance</h2>"+"".join(
        "<p>"+link("/pilots/"+p["id"],f'{p["w"]}/{p["p"]} · {p["workload"]}')+"</p>"
        for p in site.pilot.listing(token))+"<p>Provision a workload with prism-team register-pilot.</p></section>"


def redirect(path):
    return "303 See Other","text/plain",b"",[("Location",path)]


def route(site,token,path,method,env):
    match=re.fullmatch(r"/pilots/([a-f0-9]{32})(?:/(audit|evidence|reviews)(?:/([a-f0-9]{32})(\.json)?)?)?",path)
    if not match: return "404 Not Found","text/plain",b"Unknown pilot route"
    pid,section,key,download=match.groups()
    base="/pilots/"+pid
    store=site.pilot
    csrf=hmac.new(token.encode(),path.encode(),hashlib.sha256).hexdigest()
    data={}
    if method=="POST":
        size=int(env.get("CONTENT_LENGTH") or 0)
        require(0<size<=65536,"Invalid pilot form size.")
        values=parse_qs(env["wsgi.input"].read(size).decode(),strict_parsing=True)
        require(all(len(v)==1 for v in values.values()),"Duplicate form field.")
        data={k:v[0] for k,v in values.items()}
        if env.get("HTTP_ORIGIN",site.url)!=site.url or not hmac.compare_digest(data.get("csrf",""),csrf):
            raise Denied("Reopen this pilot form.")
    else: require(method=="GET","Unsupported pilot operation.")
    if section=="evidence" and key and not download and method=="GET":
        raw=store.evidence(token,pid,key)
        if raw is None: return "410 Gone","text/plain",b"Retention deadline reached. Audit metadata remains available."
        return "200 OK","application/json",raw,[("Content-Disposition",f'attachment; filename="exercise-{key}.json"')]
    if section=="audit" and not key and method=="GET":
        return "200 OK","application/json",encoded(store.audit(token,pid))
    if section=="reviews" and key:
        verb=data.get("verb")
        require(method=="GET" or (not download and verb in ("finish","sign")),"Unknown review operation.")
        record=store.report(token,pid,key,verb,data.get("digest"),data.get("decision"))
        if method=="POST": return redirect(path)
        if download: return "200 OK","application/json",encoded(record),[("Content-Disposition",f'attachment; filename="pilot-{key}.json"')]
        view,actor,_=store.view(token,pid)
        scope=view["scope"]
        doc=record["report"]
        text=link(base,scope["workload"]+" control register")
        if doc:
            text+=f'<h2>{h(doc["decision"])} · revision {doc["revision"]}</h2>'+pretty(doc)
            text+=link(path+".json","Export review JSON")
            if record["signature"]: text+="<h2>Signed decision</h2>"+pretty(record["signature"])
            elif actor==scope["reviewer"]:
                text+=button(csrf,"sign","Sign this revision",f'<input type="hidden" name="digest" value="{record["sha256"]}">'
                             '<label>Reviewer decision <select name="decision"><option>endorse</option><option>hold</option></select></label>')
        elif actor==scope["platform_owner"]: text+=button(csrf,"finish","Resume evaluation")
        return html("Pilot review "+key,text)
    require(not section,"Unknown pilot route.")
    view,actor,history=store.view(token,pid)
    p=view["scope"]
    if method=="POST":
        verb=data.get("verb")
        if verb=="checkpoint":
            key=store.checkpoint(token,pid,data["operation"],data.get("parent"))
            return redirect(base+"/reviews/"+key)
        if verb=="submit": store.select_change(token,pid,data["report"],data["change"])
        elif verb=="waive": store.waive(token,pid,data["control"],data["expires"],data["reason"])
        elif verb=="roster": store.attest(token,pid,"access")
        elif verb=="attest": store.attest(token,pid,data["control"],data["outcome"],data["artifact"])
        else: raise ValueError("Unknown pilot action.")
        return redirect(base)
    out=[f'<p>{h(p["w"])}/{h(p["p"])} · production · {h(view["decision"])}</p>',
         link(base+"/audit","Export control audit")," · ",link("/r/"+p["report"],"Production approval"),
         " · ",link(f'/recovery/runs/{p["recovery"]}/{p["recovery_revision"]}',"Pinned recovery evidence"),
         "<h2>Control register</h2>"]
    for c in view["controls"]:
        out.append(f'<section><h3>{h(c["control"])} · {h(c["outcome"])}</h3>'+pretty(c))
        if c.get("retained_until"): out.append(link(base+"/evidence/"+c["evidence"],"Open retained receipt"))
        out.append("</section>")
    out+=["<h2>Project access</h2>",pretty(view["access"]),"<h2>Open recovery actions</h2>",pretty(view["open_recovery_actions"])]
    choices='<label>Exercise <select name="control">'+"".join(f"<option>{c}</option>" for c in EXERCISES)+"</select></label>"
    if actor==p["service_owner"]:
        out.append(button(csrf,"submit","Submit production revision",'<label>Shared report ID <input required name="report"></label>'
                          '<label>Change key <input required name="change"></label>'))
    if actor==p["reviewer"]:
        out.append(button(csrf,"roster","Record access review"))
        out.append(button(csrf,"waive","Approve scoped exception",choices+'<label>Expiry (UTC) <input required name="expires"></label>'
                          '<label>Reason <select name="reason"><option>scheduled-retest</option><option>temporary-provider-gap</option></select></label>'))
    if actor==p["platform_owner"]:
        out.append(button(csrf,"attest","Record exercise receipt",choices+'<label>Observed result <select name="outcome"><option>FAIL</option>'
                          '<option>PASS</option></select></label><label>Private exercise evidence (JSON, 16 KiB) <textarea required name="artifact"></textarea></label>'))
        fields=f'<input type="hidden" name="operation" value="{uuid4().hex}">'
        if history: fields+=f'<input type="hidden" name="parent" value="{history[0]["id"]}">'
        out.append(button(csrf,"checkpoint","Prepare linked retest" if history else "Prepare pilot review",fields))
    out.append("<h2>Review history</h2>")
    for r in history: out.append("<p>"+link(base+"/reviews/"+r["id"],f'Revision {r["revision"]} · {r["id"]}')+"</p>")
    return html("Pilot · "+p["workload"],"".join(out))
