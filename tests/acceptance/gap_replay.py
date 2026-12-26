"""Late poll samples the current slot; receipt replay cannot backfill skipped source reads."""
import os
import sys
from datetime import timedelta
from pathlib import Path
from continuous import START, clock, setup, rows, count, respond, route
from prism.team import schedules, worker
from prism.team.store import transaction


def run(work):
    work.mkdir()
    os.chdir(work)
    Path("clock").write_text(START.isoformat())
    site,t,ids=setup("http://127.0.0.1:9899")
    site.sentinel.get=respond
    with transaction(site.team.path) as db:
        schedules.change(site,db,t["alice"],schedules.deployment(db,ids[0]),
                         dict(action="enable",placement="shared",source="depth",interval=60))
    worker.tick(site.sentinel,"shared")
    first=rows("SELECT key FROM samples")[0][0]
    Path("clock").write_text((START+timedelta(minutes=4)).isoformat())
    worker.tick(site.sentinel,"shared")
    query="SELECT start,end,reason FROM collection_gaps"
    gaps=rows(query)
    assert gaps==[(int(START.timestamp())+60,int(START.timestamp())+240,"worker unavailable")]
    worker.deliver(site.team,site.sentinel,first)
    assert rows(query)==gaps and count()==2
    status,body=route(site,"/s/"+ids[0]+"/schedules",t["ben"])
    assert status==200 and "10:01:00" in body and "10:04:00" in body and count()==2
    print("PASS two reads at 10:00 and 10:04, two keys; replay preserved missing UTC window [10:01, 10:04) on saved route.")

if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
