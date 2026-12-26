"""Owner-approved deployment schedules. Lane cursors are scoped to a single collector placement."""
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from . import monitoring
from .monitoring import MAX_RESPONSE_BYTES, READ_TIMEOUT_SECONDS, require, utc
from .payload import identifier
from .store import Denied, transaction
from .web import h, page

SCHEMA = """
CREATE TABLE IF NOT EXISTS worker_heartbeat(id TEXT PRIMARY KEY, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS retired_sources(deployment TEXT,source TEXT,config TEXT,reason TEXT,at TEXT,
 PRIMARY KEY(deployment,source));
CREATE TABLE IF NOT EXISTS schedules(
 id TEXT PRIMARY KEY,deployment TEXT REFERENCES deployments(id),source TEXT,placement TEXT,interval INTEGER,
 actor TEXT,grant_hash TEXT,enabled INTEGER, UNIQUE(deployment,source));
CREATE TABLE IF NOT EXISTS collection_lanes(
 schedule TEXT REFERENCES schedules(id),node TEXT,credential TEXT UNIQUE,next_due INTEGER,
 ticket TEXT,slot INTEGER,lease_end INTEGER,checkpoint TEXT,
 PRIMARY KEY(schedule,node));
CREATE TABLE IF NOT EXISTS samples(
 key TEXT PRIMARY KEY,schedule TEXT,node TEXT,slot INTEGER,collector TEXT,version TEXT,fetched TEXT,
 state TEXT,result TEXT,seq INTEGER REFERENCES observations(seq),expires TEXT,tries INTEGER DEFAULT 0,
 delivered TEXT,observed TEXT,ticket TEXT UNIQUE);
CREATE INDEX IF NOT EXISTS sample_expiry ON samples(state,expires);
CREATE TABLE IF NOT EXISTS collection_audit(schedule TEXT,actor TEXT,action TEXT,at TEXT);
CREATE TABLE IF NOT EXISTS schedule_settings(event INTEGER PRIMARY KEY,settings TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS collection_gaps(schedule TEXT,node TEXT,start INTEGER,end INTEGER,reason TEXT);
"""
DAY = timedelta(days=1)
DELIVERY_ATTEMPTS = 3


def worker_status(db, now):
    row = db.execute("SELECT max(at) FROM worker_heartbeat").fetchone()[0]
    if not row:
        return "No shared worker heartbeat recorded"
    age = (now - utc(row)).total_seconds()
    state = "running" if 0 <= age <= 30 else "heartbeat overdue"
    return f"Shared worker {state} · last heartbeat {row}"


def expire(db, now):
    for row in db.execute("SELECT * FROM samples WHERE expires<=? AND state!='expired'",(now.isoformat(),)).fetchall():
        if row["seq"]:
            saved = db.execute("SELECT result FROM observations WHERE seq=?",(row["seq"],)).fetchone()
            result = json.loads(saved[0])
            result.update(observation=None, outcome="evidence expired", freshness="unavailable")
            if "assessment" in result:
                result["assessment"] = "unknown"
            db.execute("UPDATE observations SET result=? WHERE seq=?",(json.dumps(result),row["seq"]))
        db.execute("UPDATE samples SET result=NULL,state='expired' WHERE key=?",(row["key"],))


def deployment(db, id):
    d = db.execute("SELECT * FROM deployments WHERE id=?",(id,)).fetchone()
    if not d:
        raise Denied("Deployment unavailable.")
    return d


def allowed(db, schedule, now):
    row = db.execute("""SELECT expires FROM deployments d JOIN members m USING(w,p)
        JOIN people u USING(actor) LEFT JOIN credential_expiry USING(actor)
        WHERE d.id=? AND current=1 AND actor=? AND role='owner' AND credential=?""",
        (schedule["deployment"],schedule["actor"],schedule["grant_hash"])).fetchone()
    return schedule["enabled"] and row and (not row[0] or now < utc(row[0]))


def change(site,db,token,d,fields):
    actor = site.team.access(db,token,d["w"],d["p"],("owner",))
    now = site.sentinel.clock()
    source = next((s for s in json.loads(d["sources"]) if s["id"]==fields.get("source")),None)
    require(source and d["current"])
    old = db.execute("SELECT * FROM schedules WHERE deployment=? AND source=?",(d["id"],source["id"])).fetchone()
    action = fields.get("action")
    if action == "disable":
        require(old and old["enabled"])
        sid = old["id"]
        db.execute("UPDATE schedules SET enabled=0 WHERE id=?",(sid,))
        for sample in db.execute("SELECT node,slot FROM samples WHERE schedule=? AND state='pending'",(sid,)).fetchall():
            db.execute("INSERT INTO collection_gaps VALUES(?,?,?,?,?)",(sid,sample["node"],sample["slot"],sample["slot"]+old["interval"],"disabled before delivery"))
        db.execute("UPDATE samples SET state='cancelled',result=NULL WHERE schedule=? AND state='pending'",(sid,))
        db.execute("UPDATE samples SET state='delivered' WHERE schedule=? AND state='stored'",(sid,))
        db.execute("UPDATE collection_lanes SET ticket=NULL,credential=NULL WHERE schedule=?",(sid,))
    else:
        require(action=="enable" and (not old or not old["enabled"]))
        interval, placement = int(fields["interval"]),fields["placement"]
        require(60<=interval<=86400 and placement in ("shared","node"))
        if placement=="node":
            require(source["kind"]=="prometheus" and urlsplit(source["origin"]).hostname in ("localhost","127.0.0.1","::1")
                    and "credential_env" not in source)
        sid = old["id"] if old else uuid4().hex
        digest = hashlib.sha256(token.encode()).hexdigest()
        db.execute("""INSERT INTO schedules VALUES(?,?,?,?,?,?,?,1) ON CONFLICT(id) DO UPDATE SET
          placement=excluded.placement,interval=excluded.interval,actor=excluded.actor,grant_hash=excluded.grant_hash,enabled=1""",
          (sid,d["id"],source["id"],placement,interval,actor,digest))
        db.execute("DELETE FROM collection_lanes WHERE schedule=?",(sid,))
        if placement=="shared":
            last=db.execute("SELECT MAX(slot) FROM samples WHERE schedule=? AND node=''",(sid,)).fetchone()[0]
            due=max(int(now.timestamp()),last+interval if last is not None else 0)
            db.execute("INSERT INTO collection_lanes(schedule,node,next_due) VALUES(?,'',?)",(sid,due))
    event=db.execute("INSERT INTO collection_audit VALUES(?,?,?,?)",(sid,actor,action,now.isoformat())).lastrowid
    if action=="enable":
        settings=dict(workspace=d["w"],project=d["p"],deployment=d["id"],service=d["service"],environment=d["environment"],
                      source=source["id"],credential_ref=source.get("credential_env"),placement=placement,interval_seconds=interval,
                      timeout_seconds=READ_TIMEOUT_SECONDS,response_bytes=MAX_RESPONSE_BYTES,pending_per_lane=1,
                      delivery_attempts=DELIVERY_ATTEMPTS,retention_seconds=int(DAY.total_seconds()))
        db.execute("INSERT INTO schedule_settings VALUES(?,?)",(event,json.dumps(settings)))


def enroll(site,owner,sid,node):
    identifier(node)
    with transaction(site.team.path) as db:
        s=db.execute("SELECT * FROM schedules WHERE id=?",(sid,)).fetchone()
        if not s:
            raise Denied("Schedule unavailable.")
        d=deployment(db,s["deployment"])
        actor=site.team.access(db,owner,d["w"],d["p"],("owner",))
        now=site.sentinel.clock()
        require(allowed(db,s,now) and s["placement"]=="node")
        last=db.execute("SELECT MAX(slot) FROM samples WHERE schedule=? AND node=?",(sid,node)).fetchone()[0]
        due=max(int(now.timestamp()),last+s["interval"] if last is not None else 0)
        token=secrets.token_urlsafe(32)
        db.execute("""INSERT INTO collection_lanes(schedule,node,credential,next_due) VALUES(?,?,?,?)
          ON CONFLICT(schedule,node) DO UPDATE SET credential=excluded.credential,ticket=NULL""",
          (sid,node,hashlib.sha256(token.encode()).hexdigest(),due))
        db.execute("INSERT INTO collection_audit VALUES(?,?,?,?)",(sid,actor,"enroll "+node,now.isoformat()))
        return token


def connection_config(db, deployment, fields):
    sources = json.loads(deployment["sources"])
    if len(sources) >= 8 and not fields.get("replace"):
        raise ValueError("This deployment already has eight sources.")
    if any(src["id"] == fields.get("id") for src in sources) or db.execute(
            "SELECT 1 FROM retired_sources WHERE deployment=? AND source=?", (deployment["id"],fields.get("id"))).fetchone():
        raise ValueError("Choose a source name that is unique to this deployment.")
    provider = fields.get("provider")
    require(provider in ("prometheus", "grafana"))
    source = {k:fields.get(k, "").strip() for k in ("id","origin","metric","unit")}
    source["kind"] = "prometheus"
    if provider == "grafana":
        source["datasource_uid"] = fields.get("datasource_uid", "").strip()
        if not source["datasource_uid"]:
            raise ValueError("Enter the UID of the Grafana Prometheus data source.")
    for name in ("job","instance","credential_env"):
        if value := fields.get(name, "").strip():
            source[name] = value
    if ("job" in source) != ("instance" in source):
        raise ValueError("Enter both job and instance, or leave both empty to use deployment labels.")
    source = monitoring.configure(source)
    if key := source.get("credential_env"):
        if os.environ.get(key + "_ORIGIN") != source["origin"] or not os.environ.get(key):
            raise ValueError("Set the token variable and its matching _ORIGIN on the PRISM host before connecting.")
    scan_id = None
    if deployment["report"]:
        scan_id = db.execute("SELECT source FROM reports WHERE id=?", (deployment["report"],)).fetchone()[0]
    return source, scan_id


def retire(site, db, token, d, source, reason):
    schedule = db.execute("SELECT enabled FROM schedules WHERE deployment=? AND source=?", (d["id"],source["id"])).fetchone()
    if schedule and schedule[0]:
        change(site, db, token, d, {"action":"disable","source":source["id"]})
    db.execute("INSERT INTO retired_sources VALUES(?,?,?,?,?)",
               (d["id"],source["id"],json.dumps(source),reason,site.sentinel.clock().isoformat()))


def manage_connection(site,token,id,fields):
    action = fields["action"]
    with transaction(site.team.path) as db:
        d = deployment(db,id)
        site.team.access(db,token,d["w"],d["p"],("owner",))
        require(d["current"])
        sources = json.loads(d["sources"])
        old = next((s for s in sources if s["id"]==fields.get("replace")),None)
        if fields.get("replace") and not old:
            paused=db.execute("SELECT * FROM retired_sources WHERE deployment=? AND source=? AND reason='disabled'",
                              (id,fields["replace"])).fetchone()
            require(paused and action in ("resume","remove"))
            if action=="resume":
                require(len(sources)<8)
                sources.append(json.loads(paused["config"]))
                db.execute("UPDATE deployments SET sources=? WHERE id=?", (json.dumps(sources),id))
                db.execute("DELETE FROM retired_sources WHERE deployment=? AND source=?", (id,fields["replace"]))
            else:
                db.execute("UPDATE retired_sources SET reason='removed',at=? WHERE deployment=? AND source=?",
                           (site.sentinel.clock().isoformat(),id,fields["replace"]))
            return
        if fields.get("replace"):
            require(old and old["kind"]=="prometheus")
        if action in ("disconnect","remove"):
            require(old)
            retire(site,db,token,d,old,"disabled" if action=="disconnect" else "removed")
            db.execute("UPDATE deployments SET sources=? WHERE id=?", (json.dumps([s for s in sources if s!=old]),id))
            return
        if action=="test":
            require(old)
            source = old
            scan = None
        else:
            require(action=="connect")
            source,scan = connection_config(db,d,fields)
    result = site.sentinel.sample(d,source,{},scan,site.sentinel.get)
    with transaction(site.team.path) as db:
        current = deployment(db,id)
        site.team.access(db,token,current["w"],current["p"],("owner",))
        if not current["current"] or current["sources"] != d["sources"]:
            raise ValueError("Deployment connections changed. Reload and retry.")
        if result["outcome"]!="success":
            raise ValueError("Connection test returned no usable reading. " + result["reason"])
        if action=="test":
            return result["observation"]
        if old:
            retire(site,db,token,d,old,"replaced by "+source["id"])
        updated = [s for s in sources if s!=old] + [source]
        db.execute("UPDATE deployments SET sources=? WHERE id=?", (json.dumps(updated),id))
        db.execute("INSERT INTO observations(deployment,source,result) VALUES(?,?,?)", (id,source["id"],json.dumps(result)))


def endpoint_form(csrf, previous=None):
    previous = previous or {}
    def value(name, default=""):
        return h(previous.get(name,default))
    label = "Test and save new version" if previous else "Test and connect"
    return f'''<section class="monitor"><h2>{"Edit connection" if previous else "Connect monitoring endpoint"}</h2>
<form method="post" class="endpoint-form"><input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="replace" value="{value('id')}"><label>Provider <select name="provider"><option value="prometheus">Prometheus</option>
<option value="grafana" {"selected" if "datasource_uid" in previous else ""}>Grafana · Prometheus data source</option></select></label>
<label>Source name <input required name="id" value="{h(previous.get("id","")+"-v2" if previous else "")}" placeholder="checkout-rate"></label>
<label>Server address <input required type="url" name="origin" value="{value('origin',"")}" placeholder="https://metrics.example.com"></label>
<label>Grafana data source UID <input name="datasource_uid" value="{value('datasource_uid',"")}" placeholder="For Grafana only"></label>
<label>Metric name <input required name="metric" value="{value('metric',"up")}" placeholder="up"></label>
<label>Display unit <input required name="unit" value="{value('unit',"status")}" placeholder="status"></label>
<details><summary>Target labels and authentication</summary>
<p>Leave labels empty to match service, environment and digest. To select one scrape target, enter its job and instance.</p>
<label>Job <input name="job" value="{value('job',"")}" placeholder="checkout"></label>
<label>Instance <input name="instance" value="{value('instance',"")}" placeholder="checkout:8080"></label>
<label>Bearer token variable <input name="credential_env" value="{value('credential_env',"")}" placeholder="PRISM_MONITOR_CHECKOUT"></label>
<p>For a token, configure its variable and the corresponding _ORIGIN variable on the host.</p></details>
<button name="action" value="connect">{label}</button></form></section>'''


def route(site,token,id,method,env):
    now=site.sentinel.clock()
    csrf=hmac.new(token.encode(),("schedule/"+id).encode(),hashlib.sha256).hexdigest()
    notice = ""
    if method=="POST":
        n=int(env.get("CONTENT_LENGTH") or 0)
        require(0<n<=4096)
        fields={k:v[0] for k,v in parse_qs(env["wsgi.input"].read(n).decode()).items()}
        if env.get("HTTP_ORIGIN")!=site.url or not hmac.compare_digest(fields.get("csrf",""),csrf):
            raise Denied("Schedule confirmation unavailable.")
        if fields.get("action") in ("connect","test","disconnect","remove","resume"):
            obs = manage_connection(site,token,id,fields)
            if obs:
                notice=f'<p role="status">Test succeeded · {h(obs["name"])} {h(obs["value"])} {h(obs["unit"])} · {h(obs["observed"])}</p>'
            else:
                return "303 See Other","text/plain",b"",[("Location",env.get("PATH_INFO",f"/s/{id}/connections"))]
        else:
            with transaction(site.team.path) as db:
                change(site,db,token,deployment(db,id),fields)
            return "303 See Other","text/plain",b"",[("Location",f"/s/{id}/schedules")]
    with transaction(site.team.path) as db:
        d=deployment(db,id)
        actor=site.team.access(db,token,d["w"],d["p"])
        role=db.execute("SELECT role FROM members WHERE w=? AND p=? AND actor=?",(d["w"],d["p"],actor)).fetchone()[0]
        require(method in ("GET","POST"))
        expire(db,now)
        view=f'<p>{h(d["w"])}/{h(d["p"])} · {h(d["service"])} · {h(d["environment"])}</p>'
        view += f'<p>Signed in as <strong>{h(actor)}</strong> · Project {h(role)}</p>'
        if role=="owner" and d["current"]:
            view += endpoint_form(csrf)
        view += f'<p><a href="/s/{id}">Fetch latest readings</a> · <a href="/s/{id}/saved">Saved evidence</a></p>'
        view += notice + f"<p>{h(worker_status(db,now))}</p>"
        for retired in db.execute("SELECT source,reason,at FROM retired_sources WHERE deployment=?", (id,)):
            view+=f'<p>Archived connection {h(retired[0])} · {h(retired[1])} · {h(retired[2])}. Prior observations remain in saved evidence.</p>'
            if retired[1]=="disabled" and role=="owner" and d["current"]:
                view+=f'<form method="post"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="replace" value="{h(retired[0])}"><button name="action" value="resume">Resume on demand</button><button name="action" value="remove">Remove disabled connection</button></form>'
        for src in json.loads(d["sources"]):
            s=db.execute("SELECT * FROM schedules WHERE deployment=? AND source=?",(id,src["id"])).fetchone()
            enabled=s and s["enabled"]
            state=("Enabled" if allowed(db,s,now) else "Paused · grant or deployment inactive") if enabled else "On demand"
            view+=f'<section><h2>{h(src["id"])} · {state}</h2><p>Read-only credential reference {h(src.get("credential_env","none"))}. Fetch timeout 2 s · response limit 256 KiB · sample retention 24 h.</p>'
            if src["kind"] == "prometheus":
                success=db.execute("""SELECT result FROM observations WHERE deployment=? AND source=?
                    AND json_extract(result,'$.outcome')='success' ORDER BY seq DESC LIMIT 1""",(id,src["id"])).fetchone()
                if success:
                    reading=json.loads(success[0])
                    view+=f'<p>Last successful fetch {h(reading["fetched"])} · sample time {h((reading.get("observation") or {}).get("observed","unknown"))}</p>'
                if role=="owner" and d["current"]:
                    view+=f'<form method="post"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="replace" value="{h(src["id"])}">'
                    view+='<button name="action" value="test">Test connection</button> <button name="action" value="disconnect">Disable connection</button> <button name="action" value="remove">Remove connection</button></form>'
                    view+='<details><summary>Edit connection settings</summary>'+endpoint_form(csrf,src)+'</details>'
                provider = "Grafana" if "datasource_uid" in src else "Prometheus"
                target = f'{src["job"]} / {src["instance"]}' if "job" in src else "Deployment labels"
                view += (f'<p>{provider} · {h(src["origin"])} · {h(src["metric"])} · {h(target)}</p>')
            if role=="owner" and d["current"]:
                view+=f'<form method="post"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="source" value="{h(src["id"])}">'
                if enabled:
                    view+='<button name="action" value="disable">Disable collection</button>'
                else:
                    view+='<label>Placement <select name="placement"><option>shared</option><option>node</option></select></label> <label>Interval (seconds) <input name="interval" type="number" value="60" min="60" max="86400" required></label> <button name="action" value="enable">Enable collection</button>'
                view+='</form>'
            if s:
                view+=f'<p>Schedule {s["id"]} · {h(s["placement"])} · every {s["interval"]} seconds</p>'
                for lane in db.execute("SELECT * FROM collection_lanes WHERE schedule=?",(s["id"],)):
                    due=lane["next_due"]
                    view+=f'<p>{h(lane["node"] or "Shared endpoint")} · next due {datetime.fromtimestamp(due,timezone.utc).isoformat()} · overdue {max(0,int(now.timestamp())-due) if enabled else 0} s · checkpoint {h(lane["checkpoint"] or "none")}</p>'
                    success=db.execute("SELECT MAX(observed),MAX(delivered) FROM samples WHERE schedule=? AND node=?",
                                       (s["id"],lane["node"])).fetchone()
                    view+=f'<p>Last successful observation {h(success[0] or "unknown")} · last delivery {h(success[1] or "none")}</p>'
                for query in ("SELECT node,collector,version,observed,fetched,delivered,state,key,tries,MAX(0,unixepoch(fetched)-slot) AS poll_delay_seconds FROM samples WHERE schedule=? ORDER BY slot DESC LIMIT 32",
                              "SELECT node,datetime(start,'unixepoch') AS from_utc,datetime(end,'unixepoch') AS to_utc,reason FROM collection_gaps WHERE schedule=? ORDER BY start DESC LIMIT 32",
                              "SELECT actor,action,at,settings FROM collection_audit a LEFT JOIN schedule_settings ON event=a.rowid WHERE schedule=? ORDER BY a.rowid DESC LIMIT 32"):
                    for row in db.execute(query,(s["id"],)):
                        view+="<p>"+h(" · ".join(f"{k} {v}" for k,v in dict(row).items() if v is not None))+"</p>"
            view+="</section>"
        return "200 OK","text/html",page("Connections" if env.get("PATH_INFO","").endswith("/connections") else "Collection schedules",view+f'<a href="/s/{id}/saved">Saved observations</a>')
