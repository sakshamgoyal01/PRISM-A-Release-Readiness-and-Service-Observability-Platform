"""Installed operations and incident acceptance, authenticated WSGI, fixture transport."""
import hashlib
import hmac
import json
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlencode
from phase4_share import request,URL
from phase6 import provision
from phase7_fixture import BACKUPS,Gateway
from prism.team import incidents
from prism.team.sre import SIGNALS
from prism.team.sentinel import Sentinel
from prism.team.store import Team,transaction
from workspace_browser import fixture_site as Site


def run(work):
    team,tokens,cfg,_,_=provision(work)
    g=Gateway()
    def restart():
        team=Team(work/"server/team.db")
        site=Site(team,URL)
        site.sentinel=Sentinel(team,clock=lambda:g.now,get=g.get)
        return site
    site=restart()
    reg=site.sentinel
    cmd=[str(Path(sys.executable).parent/"prism-team"),"--db",team.path,"approve-alert",
         "release","widget","production-oncall","recording"]
    for actor,code in (("eve",4),("alice",0)):
        p=subprocess.run(cmd,env=dict(os.environ,PRISM_TEAM_TOKEN=tokens[actor]),capture_output=True)
        assert p.returncode==code,(actor,p.stderr)
    id=reg.register(tokens["alice"],dict(cfg,sources=BACKUPS,alert_route="production-oncall"))
    path="/s/"+id
    def action(actor,target,verb,**fields):
        prefix="refresh" if verb=="refresh" else "incident"
        csrf=hmac.new(tokens[actor].encode(),(prefix+"/"+target).encode(),hashlib.sha256).hexdigest()
        url="/s/"+target+"/refresh" if verb=="refresh" else "/i/"+target
        return request(site,tokens[actor],url,urlencode(dict(csrf=csrf,action=verb,**fields)).encode(),content_type="application/x-www-form-urlencoded")
    def table(name):
        with transaction(team.path) as db:
            return [dict(r) for r in db.execute("SELECT * FROM "+name)]
    assert request(site,tokens["eve"],path)[0]==403 and action("eve",id,"refresh")[0]==403 and not g.calls
    assert request(site,tokens["ben"],path)[0]==200
    ids=[i["id"] for i in table("incidents")]
    assert len(ids)==2 and len(set(ids))==2
    site=restart()
    assert action("ben",id,"refresh")[0]==200
    assert [i["id"] for i in table("incidents")]==ids and len(table("recorded_alerts"))==2
    for i in ids:
        assert request(site,tokens["eve"],"/i/"+i)[0]==403 and action("eve",i,"ack")[0]==403
        assert action("ben",i,"ack",**({"owner":"ledger-oncall"} if i==ids[1] else {}))[0]==200
    assert len(g.calls)==4
    g.now+=timedelta(minutes=10)
    g.mode="recovery"
    g.stale={s["id"] for s in BACKUPS}
    assert action("ben",id,"refresh")[0]==200
    for i in ids:
        assert action("ben",i,"close")[0]==400
    g.stale.clear()
    g.now+=timedelta(minutes=1)
    assert action("ben",id,"refresh")[0]==200
    for i in ids:
        assert action("ben",i,"close")[0]==200
    site=restart()
    assert request(site,tokens["ben"],path+"/saved")[0]==200
    for i in ids:
        status,html=request(site,tokens["ben"],"/i/"+i)
        assert status==200 and b"Closure ben" in html and b"Acknowledgement ben" in html
    assert len(g.calls)==8
    rows=table("incidents")
    assert [i["owner"] for i in rows]==["database-team","ledger-oncall"]
    assert all(i["recovery"] and i["ack_time"] and i["closed_time"] for i in rows)
    assert len(table("recorded_alerts"))==2 and all(i["attempts"]==1 for i in table("alert_outbox"))
    out=dict(deployment=id,incidents=rows,deliveries=table("alert_outbox"),references=table("incident_evidence"),
             calls=list(g.calls),recorded=table("recorded_alerts"))
    (work/"incident-results.json").write_text(json.dumps(out,indent=2))
    (work/"backup-history.json").write_text(json.dumps(site.sentinel.read(tokens["ben"],id)[2],indent=2))
    common=dict(origin=URL,owner="systems-team")
    sources=[dict(common,kind="objective",id="success",resource="checkout",target_percent=99,buckets=4,bucket_minutes=15),
             dict(common,kind="capacity",id="storage",resource="disk",unit="GiB",buckets=4,bucket_minutes=15)]
    for kind in SIGNALS:
        sources.append(dict(common,kind=kind,id=kind,resource=kind+"-control",threshold=2,condition="at-most"))
    ops=reg.register(tokens["alice"],dict(cfg,sources=sources,service="fleet"))
    ops_path="/s/"+ops
    g.stale={"host"}
    g.failed={"patch"}
    all_results={}
    for mode in ("full","zero","sparse"):
        g.mode=mode
        status,body=request(site,tokens["ben"],ops_path)
        assert status==200
        results=reg.read(tokens["ben"],ops)[1]
        all_results[mode]=results
        obj,capacity,host,patch,*others=results
        if mode=="full":
            assert obj["observation"]["attainment_percent"]==98 and obj["observation"]["burn"]==2
            assert capacity["observation"]["slope_per_hour"]==4
        elif mode=="zero":
            assert obj["assessment"]=="unknown" and obj["observation"]["eligible"]==0
        else:
            assert capacity["assessment"]==obj["assessment"]=="unknown"
            assert capacity["observation"]["covered_buckets"]==1
        assert host["freshness"]=="stale" and host["assessment"]=="unknown"
        assert patch["freshness"]=="unavailable" and patch["assessment"]=="unknown"
        assert all(r["assessment"]=="healthy" for r in others)
    g.mode="full"
    g.stale.clear()
    g.failed.clear()
    assert request(site,tokens["ben"],ops_path)[0]==200
    all_results["full-fleet"]=reg.read(tokens["ben"],ops)[1]
    for measurement in all_results["full-fleet"][2:]:
        assert measurement["assessment"]=="healthy"
        assert measurement["observation"]["name"]==SIGNALS[measurement["kind"]][0]
    (work/"fleet-results.json").write_text(json.dumps(all_results,indent=2))
    print("PASS",id,"incidents",*ids,"backup requests 8, initial notifications 2, fleet requests",len(g.calls)-8)
if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
