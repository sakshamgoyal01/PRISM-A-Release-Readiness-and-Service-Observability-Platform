import json
import sys
from pathlib import Path
from phase4_share import request,URL
from phase6 import provision
from phase7_fixture import BACKUPS,Gateway
from workspace_browser import fixture_site as Site
from prism.team.sentinel import Sentinel


def run(work):
    team,tokens,config,_,_=provision(work)
    fixture=Gateway()
    site=Site(team,URL)
    site.sentinel=Sentinel(team,clock=lambda:fixture.now,get=fixture.get)
    id=site.sentinel.register(tokens["alice"],dict(config,sources=BACKUPS))
    path="/s/"+id
    rows=[]
    for mode in ("broken","healthy","unavailable"):
        fixture.mode=mode
        if mode=="unavailable":
            fixture.failed={"orders-history","ledger-history"}
        status,page=request(site,tokens["ben"],path)
        assert status==200
        result=site.sentinel.read(tokens["ben"],id)[1]
        expected={"broken":["actionable","actionable"],"healthy":["healthy","healthy"],"unavailable":["unknown","unknown"]}
        assert [r["assessment"] for r in result]==expected[mode]
        if mode=="broken":
            assert all(p.encode() in page for p in ("Missed deadline","Stale output","database-team","storage-team","01:58:00"))
        rows.extend(result)
    (work/"backup-observations.json").write_text(json.dumps(rows,indent=2))
    print("PASS installed page",id,"6 requests; missed deadline, stale output, healthy control, unavailable")
if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
