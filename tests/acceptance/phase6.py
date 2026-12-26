"""Installed WSGI acceptance. Replace only the monitoring HTTP transport; record every URL."""
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from phase4_share import URL, request, setup
from phase4_fixture import FIXTURES
from prism import service
from prism.team import payload
from prism.team.monitoring import utc
from prism.team.sentinel import Sentinel
from prism.team.store import Denied, Team
from workspace_browser import fixture_site as Site

SPEC = json.loads((FIXTURES/"phase6/expected.json").read_text())


class Sources:
    def __init__(self):
        self.clock = utc(SPEC["registered"])
        self.calls = []
        self.fail = set()
        self.retention = False

    def get(self,url,source):
        args = parse_qs(urlsplit(url).query)
        self.calls.append(dict(source=source["id"],path=urlsplit(url).path,params=args))
        if source["id"] in self.fail:
            raise TimeoutError
        scope = dict(service="checkout",environment="production",digest=SPEC["digest"])
        if source["kind"] == "prometheus":
            assert args["query"] == ['request_rate{service="checkout",environment="production",digest="'+scope["digest"]+'"}[5m]']
            stamp = utc(args["time"][0])-timedelta(seconds=5)
            return dict(status="success",data=dict(resultType="matrix",result=[
                dict(metric=dict(__name__="request_rate",**scope),values=[[stamp.timestamp(),"12.5"]])]))
        assert all(args[k] == [v] for k,v in scope.items())
        end = utc(args["until"][0])
        result = dict(scope=scope,complete=True,observed_at=end.isoformat(),alerts=[])
        if source["kind"]=="alert-history":
            since = utc(args["since"][0])
            start = since+timedelta(seconds=10) if self.retention else since
            result.update(start=start.isoformat(),end=end.isoformat(),alerts=[
                e for e in (SPEC["started_alert"],SPEC["resolved_alert"]) if start < utc(e["at"]) <= end])
        return result


def provision(work,origin=URL):
    repo,r,team,tokens = setup(work)
    def share(report):
        return team.upload(tokens["alice"],payload.preview(report["run_id"],"release","widget","example/widget"))
    original = share(r)
    (repo/"revision.txt").write_text("another deployment")
    subprocess.run(["git","-C",repo,"add","revision.txt"],check=True)
    subprocess.run(["git","-C",repo,"-c","user.name=fixture","-c","user.email=fixture@example.invalid",
                    "commit","-qm","second release"],check=True,env=dict(os.environ,
                    GIT_AUTHOR_DATE="2026-01-02T00:00:00Z",GIT_COMMITTER_DATE="2026-01-02T00:00:00Z"))
    newer = service.scan(repo,policy=FIXTURES/"phase3/policy.json",environment="production",checks=["gha.references"])
    recent = share(newer)
    sources = [dict(id="rate",kind="prometheus",origin=origin,metric="request_rate",unit="requests/s"),
               dict(id="active",kind="active-alerts",origin=origin),dict(id="events",kind="alert-history",origin=origin)]
    config = dict(workspace="release",project="widget",service="checkout",environment="production",
                  digest=SPEC["digest"],commit=SPEC["baseline_commit"],report=original,sources=sources)
    return team,tokens,config,recent,newer["project"]["revision"]["git"]


def run(work,first=False):
    team,tokens,config,recent,head = provision(work)
    site = Site(team,URL)
    sources = Sources()
    site.sentinel = Sentinel(team,clock=lambda:sources.clock,get=sources.get)
    reg = site.sentinel
    other = reg.register(tokens["alice"],dict(config,digest=SPEC["other_digest"],commit=head,report=recent))
    unknown = reg.register(tokens["alice"],dict(config,report=None))
    if first:
        config["sources"] = config["sources"][:1]
    id = reg.register(tokens["alice"],config)
    path = "/s/"+id
    assert b"unknown association" in request(site,tokens["ben"],"/s/"+unknown+"/saved")[1]
    assert config["report"].encode() not in request(site,tokens["ben"],"/s/"+other+"/saved")[1]
    try:
        reg.register(tokens["alice"],dict(config,report=recent))
    except ValueError:
        pass
    else:
        raise AssertionError("mismatched scan accepted")
    def refresh(actor):
        csrf = hmac.new(tokens[actor].encode(),("refresh/"+id).encode(),hashlib.sha256).hexdigest()
        return request(site,tokens[actor],path+"/refresh",urlencode(dict(csrf=csrf)).encode(),
                       content_type="application/x-www-form-urlencoded")
    assert request(site,tokens["eve"],path)[0] == refresh("eve")[0] == 403
    assert id.encode() not in request(site,tokens["eve"])[1]
    try:
        reg.read(tokens["eve"],id,test="rate")
    except Denied:
        pass
    else:
        raise AssertionError("unauthorized probe")
    status, empty = request(site,tokens["ben"],path+"/saved")
    assert status == 200 and b"No observations have been saved" in empty
    assert not sources.calls
    sources.clock = utc(SPEC["visits"][0])
    sources.fail = {"active"}
    code,opened = request(site,tokens["ben"],path)
    assert code == 200 and all(v.encode() in opened for v in (config["report"],"request_rate 12.5 requests/s",
                      config["digest"],config["commit"],utc(SPEC["sample"]).isoformat()))
    assert recent.encode() not in opened
    sources.clock = utc(SPEC["visits"][1])
    sources.fail = {"rate","events"}
    code,body = refresh("ben")
    assert code == 200 and b"stale" in body and b"fetch failed" in body
    results = reg.read(tokens["ben"],id)[1]
    assert results[0]["observation"]["observed"] == utc(SPEC["sample"]).isoformat()
    assert results[0]["fetched"] == sources.clock.isoformat()
    if not first:
        assert b"unavailable" in opened and results[1]["freshness"]=="fresh" and results[1]["observation"]["coverage"]=="active-only"
        assert results[2]["cursor"]==utc(SPEC["visits"][0]).isoformat()
        sources.clock = utc(SPEC["visits"][2])
        sources.fail.clear()
        sources.retention = True
        code,body = refresh("ben")
        assert code==200 and b"QueueHigh" in body and b"resolved" in body and b"History gap" in body
        hist = reg.read(tokens["ben"],id)[1][2]
        assert [e["state"] for e in hist["observation"]["alerts"]] == ["firing","resolved"]
        assert sources.calls[-1]["params"]["since"] == [utc(SPEC["visits"][0]).isoformat()]
        assert hist["gaps"] == [["2027-01-01T12:01:00+00:00","2027-01-01T12:01:10+00:00"]]
    # The owner cannot attach a previously bound scan to a different artifact.
    try:
        reg.register(tokens["alice"],dict(config,digest=SPEC["other_digest"]))
    except ValueError:
        pass
    else:
        raise AssertionError("artifact association was reassigned")
    count = len(sources.calls)
    assert count == (2 if first else 9)
    site = Site(Team(team.path),URL)
    site.sentinel = Sentinel(site.team,clock=lambda:sources.clock,get=sources.get)
    assert request(site,tokens["ben"])[0]==200
    status, saved = request(site,tokens["ben"],path+"/saved")
    assert status == 200 and b"Saved evidence" in saved and b"Observation history" in saved
    assert b"12.5 requests/s" in saved and b"Full observation records" in saved
    assert request(site,tokens["ben"],"/r/"+config["report"])[0]==200
    assert len(sources.calls)==count
    d,latest,history = site.sentinel.read(tokens["ben"],id)
    # A connection test is an explicit, owner-only probe, separate from the visit and history cursors.
    probe_sources = Sources()
    probe_sources.clock = sources.clock
    probe = Sentinel(site.team,clock=lambda:probe_sources.clock,get=probe_sources.get)
    assert probe.read(tokens["alice"],id,test="rate")[1][0]["outcome"] == "success"
    assert len(probe_sources.calls)==1 and len(probe.read(tokens["ben"],id)[2])==len(history)
    try:
        probe.read(tokens["ben"],id,test="rate")
    except Denied:
        pass
    else:
        raise AssertionError("reviewer initiated an owner connection test")
    assert len(probe_sources.calls)==1
    (work/"observed.json").write_text(json.dumps(dict(deployment=id,old=other,unknown=unknown,report=config["report"],
                         newer=recent,newer_commit=head,owner_probe_calls=probe_sources.calls,request_count=count,calls=sources.calls,history=history),indent=2))
    print("PASS",id,"running scan",config["report"],"newer scan",recent,"transport calls",count)


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve(),"--first" in sys.argv)
