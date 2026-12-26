"""Installed approval and audit milestone; all identities and inputs are synthetic."""
import hashlib
import hmac
import json
import os
import shutil
import sys
from pathlib import Path
from urllib.parse import urlencode

from phase4_share import URL,request
from prism import service
from prism.team import payload
from prism.team.store import Team
from prism.team.web import Site
from prism.infra.shared import changes

FIX=Path(__file__).resolve().parents[2]/"fixtures/phase5"


def post(site,token,path,binding,**fields):
    csrf=hmac.new(token.encode(),binding.encode(),hashlib.sha256).hexdigest()
    return request(site,token,path,urlencode(dict(csrf=csrf,**fields)).encode(),
                   content_type="application/x-www-form-urlencoded",origin=site.url)


def provision(root,team=None,tokens=None):
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.environ["PRISM_HOME"]=str(root/"scanner")
    if team is None:
        team=Team(root/"team.db")
        team.project("release","widget","example/widget")
        team.project("other","private","example/private")
        tokens={actor:team.person(actor) for actor in ("alice","ben","eve")}
        for actor,role in (("alice","owner"),("ben","reviewer")):
            team.grant("release","widget",actor,role)
        team.grant("other","private","eve","owner")
    tokens["pat"]=team.person("pat")
    team.grant("release","widget","pat","owner")
    folder=root/"private-pilot-marker"
    folder.mkdir()
    src=folder/"plan.json"
    shutil.copy(FIX/"inputs/plan.json",src)
    site=Site(team,URL)
    def share(approver,first=False):
        policy=json.loads((FIX/"policy.json").read_bytes())
        policy["environments"]["production"]["infrastructure"]["approvers"]["destructive"]=approver
        report=service.scan(src,policy=policy,environment="production",infrastructure=True)
        if first: team.map("release","widget","alice",report["project"]["id"])
        raw=payload.preview(report["run_id"],"release","widget","example/widget")
        assert b"private-pilot-marker" not in raw and b"TF_PRIVATE" not in raw
        status,body=request(site,tokens["alice"],"/reports",raw,payload.approval(URL,raw))
        assert status==201,body
        rid=json.loads(body)["id"]
        key=next(k for k,i in changes(json.loads(raw)) if i["approval"]=="pending")
        return rid,key
    def approve(actor,rid,key):
        return post(site,tokens[actor],"/r/"+rid+"/action","action/"+rid,verb="approve-change",change=key)[0]
    dual,key=share("alice",True)
    assert approve("alice",dual,key)==403 and not team.approvals(tokens["alice"],dual)
    rid,key=share("ben")
    assert approve("alice",rid,key)==403 and not team.approvals(tokens["ben"],rid)
    assert approve("ben",rid,key)==200 and len(team.approvals(tokens["ben"],rid))==1
    src.write_text(src.read_text().replace('"allocated_storage":40','"allocated_storage":45'))
    changed,newkey=share("ben")
    assert newkey!=key and approve("ben",changed,key)==403 and not team.approvals(tokens["ben"],changed)
    site=Site(Team(team.path),URL)
    for suffix in ("","/approvals","/export"):
        assert request(site,tokens["eve"],"/r/"+rid+suffix)[0]==403
    code,page=request(site,tokens["ben"],"/r/"+rid)
    row,=team.approvals(tokens["ben"],rid)
    assert code==200 and all(x in page for x in (b"uploaded by alice",b"approved by ben",row["revision"].encode()))
    print("PASS installed approval",rid,row["revision"],"changed",changed,"pending")
    return team,tokens,rid,key,changed

if __name__=="__main__":
    provision(Path(sys.argv[1]).resolve())
