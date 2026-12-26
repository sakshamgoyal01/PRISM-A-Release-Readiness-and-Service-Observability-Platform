"""Open reviewed exports through a fresh installed service process and member credential."""
import hashlib
import json
import os
import sys
from pathlib import Path

from phase4_share import URL,request
from prism.team.store import Team
from workspace_browser import fixture_site as Site


def verify(work):
    report=json.loads((work/"original.json").read_bytes())
    site=Site(Team(work/"server/team.db"),URL)
    token=os.environ["PRISM_TEAM_TOKEN"]
    path="/recovery/runs/"+report["id"]
    status,page=request(site,token,path)
    assert status==200 and b"RPO MISS" in page and b"Action resolved by reviewed retest" in page
    hashes={}
    for ext in ("json","pdf"):
        status,content=request(site,token,path+"/2."+ext)
        assert status==200 and content==(work/("original."+ext)).read_bytes()
        hashes[ext]=hashlib.sha256(content).hexdigest()
    return hashes

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]))))
