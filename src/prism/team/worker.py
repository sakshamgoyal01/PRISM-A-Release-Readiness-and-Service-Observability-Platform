"""Durable, opt-in endpoint polling and scoped node collectors."""
import argparse
import hashlib
import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener
from uuid import uuid4

from prism import __version__
from . import incidents, monitoring, schedules
from .client import NoRedirect
from .payload import identifier, origin
from .store import Denied, Team, transaction


def gap(db,sid,node,start,end,reason):
    if end<=start:
        return
    prior=db.execute("UPDATE collection_gaps SET end=? WHERE schedule=? AND node=? AND end=? AND reason=?",
                     (end,sid,node,start,reason))
    if not prior.rowcount:
        db.execute("INSERT INTO collection_gaps VALUES(?,?,?,?,?)",(sid,node,start,end,reason))


def due_slot(db,s,lane,now):
    sid,node=s["id"],lane["node"]
    stamp=int(now.timestamp())
    due=lane["next_due"]
    if due>stamp or (lane["ticket"] and lane["lease_end"]>stamp):
        return None
    interval=s["interval"]
    slot=due+(stamp-due)//interval*interval
    if lane["ticket"]:
        gap(db,sid,node,lane["slot"],lane["slot"]+interval,"node delivery missing")
    gap(db,sid,node,due,slot,"worker unavailable")
    db.execute("UPDATE collection_lanes SET next_due=?,slot=?,ticket=NULL WHERE schedule=? AND node=?",
               (slot+interval,slot,sid,node))
    return slot


def source_config(db,s):
    d=schedules.deployment(db,s["deployment"])
    return d,next(src for src in json.loads(d["sources"]) if src["id"]==s["source"])


def sample_inputs(db,s,node):
    d,src=source_config(db,s)
    scan=db.execute("SELECT source FROM reports WHERE id=?",(d["report"],)).fetchone()
    old=db.execute("""SELECT o.result FROM samples a JOIN observations o USING(seq)
        WHERE schedule=? AND node=? AND state!='expired' ORDER BY slot DESC LIMIT 1""",(s["id"],node)).fetchone()
    return d,src,json.loads(old[0]) if old else {},scan[0] if scan else None


def stage(db,s,node,slot,collector,version,result):
    # Failure metadata references the prior source timestamp. Do not retain a second copy of its payload.
    if result["outcome"]!="success":
        result["observation"]=None
        gap(db,s["id"],node,slot,slot+s["interval"],"source fetch failed")
    key=hashlib.sha256(json.dumps([s["id"],node,slot]).encode()).hexdigest()
    result.update(sample_key=key,collector=collector,collector_version=version,node=node or None)
    fetched=monitoring.utc(result["fetched"])
    observed=(result["observation"] or {}).get("observed")
    db.execute("""INSERT INTO samples(key,schedule,node,slot,collector,version,fetched,state,result,expires,observed)
        VALUES(?,?,?,?,?,?,?,'pending',?,?,?)""",
        (key,s["id"],node,slot,collector,version,result["fetched"],json.dumps(result),(fetched+schedules.DAY).isoformat(),observed))
    return key


def deliver(team,sentinel,key,after_store=None):
    with transaction(team.path) as db:
        a=db.execute("SELECT * FROM samples WHERE key=?",(key,)).fetchone()
        s=db.execute("SELECT * FROM schedules WHERE id=?",(a["schedule"],)).fetchone()
        if not schedules.allowed(db,s,sentinel.clock()) or a["state"] not in ("pending","stored"):
            return
        if a["state"]=="pending":
            if a["tries"]>=schedules.DELIVERY_ATTEMPTS or monitoring.utc(a["expires"])<=sentinel.clock():
                db.execute("UPDATE samples SET state='abandoned',result=NULL WHERE key=?",(key,))
                gap(db,s["id"],a["node"],a["slot"],a["slot"]+s["interval"],"delivery abandoned")
                return
            db.execute("UPDATE samples SET tries=tries+1 WHERE key=?",(key,))
            db.execute("SAVEPOINT observation_delivery")
            try:
                d,src=source_config(db,s)
                result=json.loads(a["result"])
                seq=db.execute("INSERT INTO observations(deployment,source,result) VALUES(?,?,?)",
                               (d["id"],src["id"],a["result"])).lastrowid
                if "assessment" in result:
                    incidents.record(db,d,src,result,seq)
                db.execute("UPDATE samples SET seq=?,state='stored',delivered=?,result=NULL WHERE key=?",
                           (seq,sentinel.clock().isoformat(),key))
            except sqlite3.Error:
                db.execute("ROLLBACK TO observation_delivery")
                return
            finally:
                db.execute("RELEASE observation_delivery")
    if after_store:
        after_store()
    def authorized(db):
        current=db.execute("SELECT * FROM schedules WHERE id=?",(a["schedule"],)).fetchone()
        return schedules.allowed(db,current,sentinel.clock())
    with transaction(team.path) as db:
        deployment=schedules.deployment(db,s["deployment"])
    incidents.deliver_pending(team,deployment,sentinel.clock,authorized,limit_attempts=3)
    with transaction(team.path) as db:
        if authorized(db):
            db.execute("UPDATE samples SET state='delivered' WHERE key=? AND state='stored'",(key,))
            db.execute("UPDATE collection_lanes SET checkpoint=? WHERE schedule=? AND node=? AND slot=?",
                       (key,s["id"],a["node"],a["slot"]))


def tick(sentinel,collector,after_store=None):
    team=sentinel.team
    with transaction(team.path) as db:
        db.execute("INSERT OR REPLACE INTO worker_heartbeat VALUES(?,?)",(collector,sentinel.clock().isoformat()))
        schedules.expire(db,sentinel.clock())
        pending=[r[0] for r in db.execute("SELECT key FROM samples WHERE state IN ('pending','stored') ORDER BY slot")]
        lanes=[r[0] for r in db.execute("""SELECT id FROM schedules JOIN collection_lanes ON schedule=id
             WHERE placement='shared' AND enabled AND next_due<=? ORDER BY next_due""",(int(sentinel.clock().timestamp()),))]
    for key in pending:
        deliver(team,sentinel,key,after_store)
    for sid in lanes:
        with transaction(team.path) as db:
            s=db.execute("SELECT * FROM schedules WHERE id=?",(sid,)).fetchone()
            lane=db.execute("SELECT * FROM collection_lanes WHERE schedule=? AND node=''",(sid,)).fetchone()
            now=sentinel.clock()
            if not lane or not schedules.allowed(db,s,now) or db.execute(
                    "SELECT 1 FROM samples WHERE schedule=? AND state IN ('pending','stored')",(sid,)).fetchone():
                continue
            slot=due_slot(db,s,lane,now)
            if slot is None:
                continue
            ticket = uuid4().hex
            db.execute("UPDATE collection_lanes SET ticket=?,lease_end=? WHERE schedule=? AND node=''",
                       (ticket,int(now.timestamp())+30,sid))
            inputs = sample_inputs(db,s,"")
        result = sentinel.sample(*inputs,sentinel.get)
        with transaction(team.path) as db:
            lane = db.execute("SELECT ticket FROM collection_lanes WHERE schedule=? AND node=''", (sid,)).fetchone()
            s = db.execute("SELECT * FROM schedules WHERE id=?", (sid,)).fetchone()
            if not lane or lane["ticket"] != ticket or not schedules.allowed(db,s,sentinel.clock()):
                continue
            key=stage(db,s,"",slot,collector,__version__,result)
            db.execute("UPDATE collection_lanes SET ticket=NULL WHERE schedule=? AND node=''",(sid,))
        deliver(team,sentinel,key,after_store)


def node_rpc(site,token,method,env):
    """A per-node capability only leases one owner's source and submits its bounded response."""
    monitoring.require(method=="POST" and env.get("CONTENT_TYPE")=="application/json")
    n=int(env.get("CONTENT_LENGTH") or 0)
    monitoring.require(0<n<=300000)
    data=json.loads(env["wsgi.input"].read(n))
    with transaction(site.team.path) as db:
        lane=db.execute("SELECT * FROM collection_lanes WHERE credential=?",
                        (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
        if not lane:
            raise Denied("Collector unavailable.")
        s=db.execute("SELECT * FROM schedules WHERE id=?",(lane["schedule"],)).fetchone()
        now=site.sentinel.clock()
        if not schedules.allowed(db,s,now) or s["placement"]!="node" or data["node"]!=lane["node"]:
            raise Denied("Collector unavailable.")
        d,src=source_config(db,s)
        if data["action"]=="lease":
            pending=db.execute("SELECT 1 FROM samples WHERE schedule=? AND node=? AND state IN ('pending','stored')",
                               (s["id"],lane["node"])).fetchone()
            slot=None if pending else due_slot(db,s,lane,now)
            reply={}
            if slot is not None:
                ticket=uuid4().hex
                db.execute("UPDATE collection_lanes SET ticket=?,lease_end=? WHERE schedule=? AND node=?",
                           (ticket,int(now.timestamp())+30,s["id"],lane["node"]))
                reply=dict(ticket=ticket,source=src,service=d["service"],environment=d["environment"],
                           digest=d["digest"],at=now.isoformat())
        else:
            monitoring.require(data["action"]=="submit")
            prior=db.execute("SELECT key FROM samples WHERE schedule=? AND node=? AND ticket=?",
                             (s["id"],lane["node"],data["ticket"])).fetchone()
            if prior:
                return "200 OK","application/json",json.dumps({"key":prior["key"]}).encode()
            monitoring.require(lane["ticket"]==data["ticket"] and lane["lease_end"]>=now.timestamp())
            result = site.sentinel.sample(*sample_inputs(db,s,lane["node"]),lambda url,source:data["response"])
            key=stage(db,s,lane["node"],lane["slot"],lane["node"],identifier(data["version"]),result)
            db.execute("UPDATE samples SET ticket=? WHERE key=?",(data["ticket"],key))
            db.execute("UPDATE collection_lanes SET ticket=NULL WHERE schedule=? AND node=?",(s["id"],lane["node"]))
            reply=dict(key=key)
    if "key" in reply:
        deliver(site.team,site.sentinel,reply["key"])
    return "200 OK","application/json",json.dumps(reply).encode()


def poll_node(base,node,token,spool):
    def rpc(action,**fields):
        req=Request(base+"/collector",json.dumps(dict(action=action,node=node,**fields)).encode(),
                    headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        with build_opener(ProxyHandler({}),NoRedirect()).open(req,timeout=5) as response:
            return json.loads(response.read(8192))
    def submit(packet):
        packet["tries"]+=1
        temporary=spool.with_suffix(".tmp")
        with open(temporary,"w",opener=lambda path,flags:os.open(path,flags,0o600)) as stream:
            json.dump(packet,stream)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(spool)
        rpc("submit",ticket=packet["ticket"],response=packet["response"],version=__version__)
        spool.unlink()
    if spool.exists():
        packet=json.loads(spool.read_bytes())
        if packet["tries"]<schedules.DELIVERY_ATTEMPTS:
            submit(packet)
            return
        spool.unlink()
    job=rpc("lease")
    if job:
        source=monitoring.configure(job["source"])
        monitoring.require(source["kind"]=="prometheus" and urlsplit(source["origin"]).hostname in ("localhost","127.0.0.1","::1")
                           and "credential_env" not in source)
        raw=None
        def capture(url,src):
            nonlocal raw
            raw=monitoring.get_json(url,src)
            return raw
        at=monitoring.utc(job["at"])
        try:
            obs=monitoring.observe(source,job["service"],job["environment"],job["digest"],at,at,capture)
            metric={k:job[k] for k in ("service","environment","digest")}
            if "job" in source:
                metric.update(job=source["job"], instance=source["instance"])
            metric["__name__"]=source["metric"]
            raw={"status":"success","data":{"resultType":"matrix","result":[{"metric":metric,
                 "values":[[monitoring.utc(obs["observed"]).timestamp(),str(obs["value"])]]}]}}
        except (OSError,KeyError,ValueError,TypeError,IndexError):
            raw=None
        submit(dict(ticket=job["ticket"],response=raw,tries=0))


def main(argv=None):
    from .web import Site
    p=argparse.ArgumentParser(prog="prism-worker")
    p.add_argument("--db",default=os.getenv("PRISM_TEAM_DB",str(Path.home()/".prism-team/team.db")))
    p.add_argument("--id",default="shared-worker",type=identifier)
    p.add_argument("--once",action="store_true")
    p.add_argument("--team-origin")
    p.add_argument("--node")
    p.add_argument("--spool",type=Path)
    p.add_argument("--enroll",metavar="SCHEDULE")
    args=p.parse_args(argv)
    if args.team_origin:
        base=origin(args.team_origin)
        node=identifier(args.node)
        if args.spool is None:
            p.error("node collection requires --spool PATH in a private writable directory")
        def run():
            poll_node(base,node,Path(os.environ["PRISM_NODE_KEY_FILE"]).read_text().strip(),args.spool)
    else:
        site=Site(Team(args.db),"http://localhost")
        if args.enroll:
            print(schedules.enroll(site,os.environ["PRISM_TEAM_TOKEN"],args.enroll,args.node))
            return
        def run():
            tick(site.sentinel,args.id)
    while True:
        parent = os.environ.get("PRISM_SUPERVISOR_PID")
        if parent and str(os.getppid()) != parent:
            return
        try:
            run()
        except (OSError,sqlite3.Error,ValueError) as err:
            if args.once:
                raise
            print("Collection temporarily unavailable:",type(err).__name__,flush=True)
        if args.once:
            return
        time.sleep(5)
