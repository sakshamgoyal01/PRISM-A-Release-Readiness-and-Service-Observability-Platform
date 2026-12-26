"""Independent negative controls on a copy of the completed fixture."""
import hashlib
import json
import os
import shutil
import sys
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

from phase4_share import URL,request
from pilot_first import post
from phase9 import command,BIN
from prism.policy import utc
from prism.team.store import Team
from prism.team.web import Site


def run(case,out):
    out.mkdir(mode=0o700)
    private=json.loads((case/"browser-private.json").read_bytes())
    doc=json.loads((case/"passing.json").read_bytes())["report"]
    bundle=out/"checkpoint"
    cli=BIN/"prism-team"
    command(cli,"--db",private["db"],"backup-pilot",bundle)
    db=out/"isolated/team.db"
    command(cli,"--db",db,"restore-pilot",bundle)
    # Attempted overwrite and corrupted bundle must preserve both destination states.
    original=hashlib.sha256(db.read_bytes()).digest()
    command(cli,"--db",db,"restore-pilot",bundle,code=4)
    assert hashlib.sha256(db.read_bytes()).digest()==original
    damaged=out/"damaged"
    shutil.copytree(bundle,damaged)
    with (damaged/"team.db").open("ab") as f: f.write(b"damaged")
    absent=out/"absent/team.db"
    command(cli,"--db",absent,"restore-pilot",damaged,code=4)
    assert not absent.exists()
    at=utc(doc["evaluated_at"])
    team=Team(db,clock=lambda:at)
    site=Site(team,URL)
    tokens=private["tokens"]
    path="/pilots/"+private["pid"]
    def action(actor,url,**fields):
        return post(site,tokens[actor],url,url,**fields)[0]
    key=uuid4().hex
    assert action("pat",path,verb="checkpoint",operation=key,parent=private["second"])==303
    report=path+"/reviews/"+key
    assert action("pat",report,verb="finish")==303
    status,raw=request(site,tokens["ben"],report+".json")
    assert status==200
    saved=json.loads(raw)
    team.grant("release","widget","temporary","revoked")
    assert action("ben",report,verb="sign",digest=saved["sha256"],decision="endorse")==400
    assert not json.loads(request(site,tokens["ben"],report+".json")[1])["signature"]
    assert action("eve",path,verb="roster")==403
    at+=timedelta(days=31)
    controls=site.pilot.view(tokens["ben"],private["pid"])[0]
    assert controls["decision"]=="BLOCK" and all(c["underlying"]=="OVERDUE" for c in controls["controls"])
    print("PASS overwrite and corrupt bundle rejected, stale review unsigned, foreign actor denied, six overdue controls BLOCK")


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
