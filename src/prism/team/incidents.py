"""Incident lifecycle, durable evidence references and owner-approved initial notifications."""
import hashlib
import hmac
import json
import os
from datetime import timedelta
from http.client import HTTPException
from urllib.parse import parse_qs
from urllib.request import ProxyHandler, Request, build_opener
from uuid import uuid4

from .client import NoRedirect
from .monitoring import configure, require, utc
from .payload import identifier
from .sre import window
from .store import Denied, transaction, operation_lock
from .web import h, page

SCHEMA = """
CREATE TABLE IF NOT EXISTS alert_routes(w TEXT,p TEXT,name TEXT,config TEXT,actor TEXT,approved TEXT,
 PRIMARY KEY(w,p,name), FOREIGN KEY(w,p) REFERENCES projects(w,p));
CREATE TABLE IF NOT EXISTS deployment_routes(deployment TEXT PRIMARY KEY REFERENCES deployments(id),name TEXT);
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,w TEXT,p TEXT,service TEXT,environment TEXT,resource TEXT,
 kind TEXT,symptom TEXT,policy TEXT,owner TEXT,route TEXT,opened TEXT,ack_actor TEXT,ack_time TEXT,
 closed_actor TEXT,closed_time TEXT,recovery INTEGER REFERENCES observations(seq));
CREATE UNIQUE INDEX IF NOT EXISTS ongoing_incident ON incidents(w,p,service,environment,resource,kind,symptom)
 WHERE closed_time IS NULL;
CREATE TABLE IF NOT EXISTS incident_evidence(incident TEXT REFERENCES incidents(id),seq INTEGER REFERENCES observations(seq),
 PRIMARY KEY(incident,seq));
CREATE TABLE IF NOT EXISTS alert_outbox(incident TEXT PRIMARY KEY REFERENCES incidents(id),attempts INTEGER DEFAULT 0,
 receipt TEXT,delivered TEXT);
CREATE TABLE IF NOT EXISTS recorded_alerts(incident TEXT PRIMARY KEY REFERENCES incidents(id),body TEXT);
"""


def approve(team,token,w,p,name,origin,credential_env,clock):
    with transaction(team.path) as db:
        actor=team.access(db,token,w,p,("owner",))
        identifier(name)
        config={"mode":"recording"}
        if origin!="recording":
            spec=dict(id=name,kind="active-alerts",origin=origin)
            if credential_env:
                spec["credential_env"]=credential_env
            config=dict(configure(spec),mode="webhook")
        elif credential_env:
            raise ValueError("Recording destinations use no credential.")
        db.execute("INSERT INTO alert_routes VALUES(?,?,?,?,?,?)",(w,p,name,json.dumps(config),actor,clock().isoformat()))


def bind(db,deployment,w,p,name):
    if name is not None:
        if not db.execute("SELECT 1 FROM alert_routes WHERE w=? AND p=? AND name=?",(w,p,identifier(name))).fetchone():
            raise ValueError("Approve the alert connection in this project first.")
        db.execute("INSERT INTO deployment_routes VALUES(?,?)",(deployment,name))


def record(db,d,source,result,seq):
    scope=(d["w"],d["p"],d["service"],d["environment"],source["resource"],source["kind"])
    query="SELECT * FROM incidents WHERE w=? AND p=? AND service=? AND environment=? AND resource=? AND kind=? AND closed_time IS NULL"
    active=list(db.execute(query,scope))
    symptom=(result["observation"] or {}).get("reason")
    policy=result["criterion"]
    if result["assessment"]=="actionable" and not any(i["symptom"]==symptom for i in active):
        last=db.execute("SELECT o.result FROM incidents i JOIN observations o ON o.seq=i.recovery "
                        "WHERE i.w=? AND i.p=? AND i.service=? AND i.environment=? AND i.resource=? "
                        "AND i.kind=? AND i.symptom=? AND i.policy=? ORDER BY o.seq DESC LIMIT 1",(*scope,symptom,policy)).fetchone()
        if last and utc(result["observation"]["observed"])<=utc(json.loads(last[0])["observation"]["observed"]):
            return
        dest=db.execute("SELECT name FROM deployment_routes WHERE deployment=?",(d["id"],)).fetchone()
        id=uuid4().hex
        db.execute("INSERT INTO incidents(id,w,p,service,environment,resource,kind,symptom,policy,owner,route,opened)"
                   " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",(id,*scope,symptom,policy,source["owner"],dest[0] if dest else None,result["fetched"]))
        if dest:
            db.execute("INSERT INTO alert_outbox(incident) VALUES(?)",(id,))
        active=list(db.execute(query,scope))
    for incident in active:
        db.execute("INSERT INTO incident_evidence VALUES(?,?)",(incident["id"],seq))


def send(config,body):
    headers={"Content-Type":"application/json","Idempotency-Key":body["incident"]}
    if config.get("credential_env"):
        token=os.environ.get(config["credential_env"])
        require(os.environ.get(config["credential_env"]+"_ORIGIN")==config["origin"] and token and "\n" not in token and "\r" not in token)
        headers["Authorization"]="Bearer "+token
    request=Request(config["origin"]+"/v1/incidents",data=json.dumps(body).encode(),headers=headers)
    with build_opener(ProxyHandler({}),NoRedirect()).open(request,timeout=2) as response:
        raw=response.read(8193)
    require(len(raw)<=8192)
    data=json.loads(raw)
    require(data["incident"]==body["incident"])
    return identifier(data["receipt"])


def dispatch(team,token,d,clock):
    def authorized(db):
        team.access(db,token,d["w"],d["p"])
        return True
    deliver_pending(team,d,clock,authorized)


def deliver_pending(team,d,clock,authorized,limit_attempts=None):
    with operation_lock(team.path,"notifications"):
        with transaction(team.path) as db:
            if not authorized(db):
                return
            pending=db.execute("SELECT i.*,r.config FROM incidents i JOIN alert_outbox o ON o.incident=i.id "
                               "JOIN alert_routes r ON (i.w,i.p,i.route)=(r.w,r.p,r.name) WHERE i.w=? AND i.p=? "
                               "AND i.service=? AND i.environment=? AND o.receipt IS NULL AND (? IS NULL OR o.attempts<?) ORDER BY i.opened LIMIT 16",
                               (d["w"],d["p"],d["service"],d["environment"],limit_attempts,limit_attempts)).fetchall()
        for i in pending:
            config=json.loads(i["config"])
            body={k:i[k] for k in ("w","p","service","environment","resource","symptom","opened","route")}
            body.update(owner=json.loads(i["policy"])["owner"],incident=i["id"])
            with transaction(team.path) as db:
                if not authorized(db):
                    return
                db.execute("UPDATE alert_outbox SET attempts=attempts+1 WHERE incident=?",(i["id"],))
                if config["mode"]=="recording":
                    db.execute("INSERT OR IGNORE INTO recorded_alerts VALUES(?,?)",(i["id"],json.dumps(body)))
            try:
                receipt=i["id"] if config["mode"]=="recording" else send(config,body)
            except (OSError,HTTPException,ValueError,KeyError,TypeError,RecursionError):
                continue
            with transaction(team.path) as db:
                db.execute("UPDATE alert_outbox SET receipt=?,delivered=? WHERE incident=?",(receipt,clock().isoformat(),i["id"]))


def links(team,token,d,*,closed_only=False):
    with transaction(team.path) as db:
        team.access(db,token,d["w"],d["p"])
        rows=db.execute("SELECT * FROM incidents WHERE w=? AND p=? AND service=? AND environment=? AND (?=0 OR closed_time IS NOT NULL) ORDER BY opened DESC",
                        (d["w"],d["p"],d["service"],d["environment"],closed_only))
        items="".join(f'<li><a href="/i/{i["id"]}">{h(i["resource"])} · {h(i["symptom"])}</a> · '
                      f'{"closed" if i["closed_time"] else "open"}</li>' for i in rows)
    return "<section><h2>Incidents</h2><ul>"+items+"</ul></section>" if items else ""


def recovery(db,i,clock):
    latest=db.execute("SELECT e.seq,o.result,d.current FROM incident_evidence e JOIN observations o ON o.seq=e.seq "
                      "JOIN deployments d ON d.id=o.deployment WHERE e.incident=? ORDER BY e.seq DESC LIMIT 1",(i["id"],)).fetchone()
    r=json.loads(latest["result"])
    obs=r["observation"]
    now=clock()
    ok=latest["current"] and r.get("assessment")=="healthy" and r.get("criterion")==i["policy"]
    if ok:
        observed=utc(obs["observed"])
        ok=timedelta()<=now-observed<=timedelta(minutes=5)
    if ok:
        # Recovery must postdate the latest evidence of this symptom, even if an older sample arrived later.
        problems=db.execute("SELECT o.result FROM incident_evidence e JOIN observations o ON o.seq=e.seq WHERE e.incident=?",
                            (i["id"],))
        ok=all(observed>utc(prior["observation"]["observed"]) for entry in problems
               if (prior:=json.loads(entry[0])).get("assessment")=="actionable" and prior["observation"]["reason"]==i["symptom"])
    if ok and i["kind"]=="backup":
        policy=json.loads(i["policy"])
        _,_,due=window(policy,now)
        ok=obs["expected_run"]==due.date().isoformat() and now-utc(obs["output"])<=timedelta(minutes=policy["max_output_minutes"])
    if ok and i["kind"]=="objective":
        _,end,_=window(json.loads(i["policy"]),now)
        ok=utc(obs["window_end"])==end
    if not ok:
        raise ValueError("Closure requires fresh, complete recovery evidence for the current resource and criterion.")
    return latest["seq"]


def route(site,token,id,method,env):
    clock=site.sentinel.clock
    csrf=hmac.new(token.encode(),("incident/"+id).encode(),hashlib.sha256).hexdigest()
    with transaction(site.team.path) as db:
        from .schedules import expire
        i=db.execute("SELECT * FROM incidents WHERE id=?",(id,)).fetchone()
        if not i:
            raise Denied("Incident unavailable.")
        roles=("owner","reviewer") if method=="POST" else ("owner","reviewer","uploader")
        actor=site.team.access(db,token,i["w"],i["p"],roles)
        expire(db,clock())
        if method=="POST":
            size=int(env.get("CONTENT_LENGTH") or 0)
            require(0<size<=512)
            form=parse_qs(env["wsgi.input"].read(size).decode())
            if env.get("HTTP_ORIGIN",site.url)!=site.url or not hmac.compare_digest(form.get("csrf",[""])[0],csrf):
                raise Denied("Incident confirmation unavailable.")
            action=form.get("action",[""])[0]
            if action=="ack" and not i["closed_time"]:
                owner=identifier(form.get("owner",[i["owner"]])[0])
                db.execute("UPDATE incidents SET ack_actor=?,ack_time=?,owner=? WHERE id=? AND ack_actor IS NULL",
                           (actor,clock().isoformat(),owner,id))
            elif action=="close" and i["ack_actor"] and not i["closed_time"]:
                seq=recovery(db,i,clock)
                db.execute("UPDATE incidents SET closed_actor=?,closed_time=?,recovery=? WHERE id=?",(actor,clock().isoformat(),seq,id))
            else:
                raise ValueError("Action unavailable for this incident state.")
            i=db.execute("SELECT * FROM incidents WHERE id=?",(id,)).fetchone()
        elif method!="GET":
            raise ValueError("Unsupported incident operation.")
        delivery=db.execute("SELECT * FROM alert_outbox WHERE incident=?",(id,)).fetchone()
        text=(f'<p>{h(i["w"])}/{h(i["p"])} · {h(i["service"])} · {h(i["environment"])}</p>'
              f'<h2>{h(i["resource"])} · {h(i["symptom"])}</h2><p>Opened {h(i["opened"])} · follow-up owner {h(i["owner"])}</p>'
              f'<p>Escalation {h(i["route"] or "unconfigured")} · receipt {h(delivery["receipt"] if delivery and delivery["receipt"] else "none")}</p>'
              f'<p>Acknowledgement {h(i["ack_actor"] or "pending")} {h(i["ack_time"] or "")}</p>'
              f'<p>Closure {h(i["closed_actor"] or "open")} {h(i["closed_time"] or "")} · recovery evidence {h(i["recovery"] or "pending")}</p>')
        role=db.execute("SELECT role FROM members WHERE w=? AND p=? AND actor=?",(i["w"],i["p"],actor)).fetchone()[0]
        if not i["closed_time"] and role in ("owner","reviewer"):
            action,label=("close","Close incident") if i["ack_actor"] else ("ack","Acknowledge")
            owner_field = (f'<label>Follow-up owner <input name="owner" value="{h(i["owner"])}" required></label> '
                           if action=="ack" else "")
            text+=(f'<form method="post">{owner_field}<input type="hidden" name="csrf" value="{csrf}"><button name="action" '
                   f'value="{action}">{label}</button></form>')
        rows=db.execute("SELECT o.seq,o.result FROM observations o JOIN incident_evidence e ON o.seq=e.seq "
                        "WHERE e.incident=? ORDER BY o.seq DESC LIMIT 100",(id,))
        for row in rows:
            r=json.loads(row["result"])
            visible={k:r[k] for k in ("deployment","source","fetched","freshness","assessment","observation")}
            text+=f'<details><summary>Evidence {row["seq"]} · {h(r["assessment"])} · {h(r["fetched"])}</summary><pre>{h(json.dumps(visible,indent=2))}</pre></details>'
        related=db.execute("SELECT r.id FROM recovery_reports r JOIN recovery_plans p ON p.id=r.plan "
                           "WHERE r.incident=? AND p.w=? AND p.p=? ORDER BY r.rowid",(id,i["w"],i["p"]))
        for report in related:
            text+=f'<p><a href="/recovery/runs/{report[0]}">Recovery report {report[0]}</a></p>'
        return "200 OK","text/html",page("Incident "+id,text)
