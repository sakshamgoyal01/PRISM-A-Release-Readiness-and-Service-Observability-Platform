"""Installed-team route, worker contention and offline restore with synthetic monitoring transport."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Event
import hashlib
import hmac
import json
import os
import statistics
import subprocess
import sys
import time
from urllib.parse import urlencode

from phase4_share import URL, request
from phase6 import provision
from prism.team import worker
from prism.team.store import Team
from prism.ui.workspace import Workspace


def run(work):
    team, tokens, config, _, _ = provision(work)
    owner, reviewer, outsider = (tokens[n] for n in ("alice","ben","eve"))
    site = Workspace(team, URL)
    site.team_only = True
    dep = site.sentinel.register(owner, dict(config,sources=[]))
    path = "/s/"+dep+"/connections"
    report = "/r/"+config["report"]
    csrf = hmac.new(owner.encode(),("schedule/"+dep).encode(),hashlib.sha256).hexdigest()
    def action(verb, **args):
        return request(site,owner,path,urlencode(dict(csrf=csrf,action=verb,**args)).encode(),
                       content_type="application/x-www-form-urlencoded",origin=URL)
    def sample(url,src):
        return dict(status="success",data=dict(resultType="matrix",result=[dict(
            metric=dict(__name__="up",job="web",instance="web:8000"),
            values=[[time.time()-1,"1"]])]))
    site.sentinel.get = sample
    fields=dict(provider="prometheus",origin="http://localhost",job="web",instance="web:8000",metric="up",unit="status")
    assert action("connect",id="original",**fields)[0]==303
    assert action("connect",id="updated",replace="original",**fields)[0]==303
    assert action("test",replace="updated")[0]==200
    assert action("disconnect",replace="updated")[0]==303
    assert action("resume",replace="updated")[0]==303
    assert action("enable",source="updated",interval=60,placement="shared")[0]==303
    assert request(site,outsider,path)[0]==403
    assert request(site,reviewer,"/_open")[0]==403
    assert request(site,reviewer,"/readyz")[0]==503
    started=Event()
    def timeout(*args):
        started.set()
        time.sleep(2)
        raise TimeoutError
    site.sentinel.get=timeout
    def saved_read(_):
        start=time.perf_counter()
        assert request(site,reviewer,report)[0]==200
        return (time.perf_counter()-start)*1000
    with ThreadPoolExecutor(5) as pool:
        poll=pool.submit(worker.tick,site.sentinel,"shared-worker")
        assert started.wait(2)
        durations=list(pool.map(saved_read,range(40)))
        assert not poll.done() and max(durations)<1500
        poll.result()
    print(f"40 report reads, 4 reader threads, 1 worker, 2 s timeout · median {statistics.median(durations):.2f} ms · max {max(durations):.2f} ms")
    assert request(site,reviewer,"/readyz")[0]==200
    assert b"fetch failed" in request(site,reviewer,"/s/"+dep+"/saved")[1]
    before=request(site,reviewer,report+"/export")[1]
    cli=Path(sys.executable).with_name("prism-team")
    restored=work/"restored"/"team.db"
    for db,cmd in ((team.path,"backup-pilot"),(restored,"restore-pilot")):
        subprocess.run([cli,"--db",db,cmd,work/"backup"],check=True)
    site=Workspace(Team(restored),URL)
    site.team_only=True
    site.sentinel.get=lambda *_: (_ for _ in ()).throw(AssertionError("saved evidence fetched"))
    assert request(site,reviewer,report+"/export")== (200,before)
    state=request(site,reviewer,path)[1]
    assert all(s in state for s in (b"original",b"updated",b"Enabled",b"replaced by updated"))
    assert request(site,outsider,report+"/export")[0]==403
    assert request(site,outsider,path)[0]==403
    assert request(site,reviewer,"/s/"+dep+"/saved")[0]==200
    assert action("remove",replace="updated")[0]==303
    assert b"updated" in request(site,reviewer,"/s/"+dep+"/saved")[1]
    # An overdue collector is distinct from an enabled schedule. The installed
    # worker can restart against this restored store; archived sources stay quiet.
    clock=site.sentinel.clock
    site.sentinel.clock=lambda: clock()+timedelta(minutes=1)
    assert request(site,reviewer,"/readyz")[0]==503
    site.sentinel.clock=clock
    subprocess.run([Path(sys.executable).with_name("prism-worker"),"--db",restored,"--once"],check=True)
    assert request(site,reviewer,"/readyz")[0]==200
    assert request(site,reviewer,report+"/export")== (200,before)
    print("PASS overdue heartbeat and restarted installed worker; historical review intact")
    print("PASS restored audience, schedules, source versions, timeout history and identical export",
          hashlib.sha256(before).hexdigest())


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
