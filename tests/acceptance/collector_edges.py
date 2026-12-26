"""Direct installed route, bounded delivery failure, notifications and two node identities."""
import io
import json
import os
import sqlite3
import sys
from datetime import timedelta
from pathlib import Path

from continuous import START, clock, setup, rows, count, route, respond
from phase7_fixture import BACKUPS, Gateway
from prism.team import incidents, schedules, worker
from prism.team.store import transaction


def run(work):
    work.mkdir()
    os.chdir(work)
    Path("clock").write_text(START.isoformat())
    site,t,ids=setup("http://127.0.0.1:9899")
    def configure(id,source,placement):
        with transaction(site.team.path) as db:
            schedules.change(site,db,t["alice"],schedules.deployment(db,id),
                             dict(action="enable",source=source,interval=60,placement=placement))
            return db.execute("SELECT id FROM schedules WHERE deployment=?",(id,)).fetchone()[0]
    sid=configure(ids[0],"depth","node")
    def rpc(token,**data):
        body=json.dumps(data).encode()
        env={"HTTP_AUTHORIZATION":"Bearer "+token,"PATH_INFO":"/collector","REQUEST_METHOD":"POST",
             "CONTENT_TYPE":"application/json","CONTENT_LENGTH":str(len(body)),"wsgi.input":io.BytesIO(body)}
        status=[]
        reply=b"".join(site(env,lambda s,h:status.append(int(s[:3]))))
        return status[0],json.loads(reply) if status[0]==200 else None
    for node in ("node-a","node-b"):
        key=schedules.enroll(site,t["alice"],sid,node)
        assert rpc(key,node="wrong-node",action="lease")[0]==403
        status,job=rpc(key,node=node,action="lease")
        assert status==200 and job["source"]["id"]=="depth"
        assert rpc(key,node=node,action="lease")== (200,{})
        data=respond("http://localhost/?time="+START.isoformat().replace("+","%2B"))
        packet=dict(node=node,action="submit",version="0.14.0rc1",response=data,ticket=job["ticket"])
        status,reply=rpc(key,**packet)
        assert status==200 and rpc(key,**packet)==(200,reply)
    assert rows("SELECT COUNT(DISTINCT node),COUNT(DISTINCT key),COUNT(*) FROM samples")==[(2,2,2)]
    assert rpc(t["eve"],node=node,action="lease")[0]==403
    g=Gateway()
    g.now=START
    site.sentinel.get=g.get
    incidents.approve(site.team,t["alice"],"acme","orders","oncall","recording",None,clock)
    with transaction(site.team.path) as db:
        original=dict(schedules.deployment(db,ids[0]))
    dep=site.sentinel.register(t["alice"],dict(workspace="acme",project="orders",service="orders",environment="production",
                    digest=original["digest"],commit=original["revision"],report=None,sources=BACKUPS[:1],alert_route="oncall"))
    configure(dep,"orders-history","shared")
    try:
        worker.tick(site.sentinel,"collector",lambda:(_ for _ in ()).throw(InterruptedError()))
    except InterruptedError:
        pass
    worker.tick(site.sentinel,"collector")
    assert len(g.calls)==1 and len(rows("SELECT id FROM incidents"))==len(rows("SELECT incident FROM recorded_alerts"))==1
    Path("clock").write_text((START+timedelta(minutes=1)).isoformat())
    with transaction(site.team.path) as db:
        db.execute("CREATE TRIGGER outage BEFORE INSERT ON observations BEGIN SELECT RAISE(ABORT,'fixture offline'); END")
    for _ in range(5):
        try:
            worker.tick(site.sentinel,"collector")
        except sqlite3.IntegrityError:
            pass
    assert len(g.calls)==2 and rows("SELECT tries,state FROM samples WHERE slot=?".replace("?",str(int(clock().timestamp()))))==[(3,"abandoned")]
    print("Two isolated node tokens, equal values, two keys; node replay preserved both rows; source calls",count())
    print("Shared actionable requests",g.calls,"incidents",rows("SELECT id FROM incidents"),"notifications",rows("SELECT incident FROM recorded_alerts"))
    print("Delivery failure",rows("SELECT node,state,tries FROM samples"),"gaps",rows("SELECT start,end,reason FROM collection_gaps"))

if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
