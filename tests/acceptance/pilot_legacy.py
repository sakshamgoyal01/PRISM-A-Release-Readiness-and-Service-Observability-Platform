"""Run under the installed frozen Phase 8 interpreter before upgrade and after rollback."""
import hashlib
import json
import sys
from pathlib import Path
from phase8 import prepare,STOP,UP
from phase4_share import URL,request
from prism.team.web import Site
from prism.team.store import Team


def incident_content(site,token,incident):
    status,body=request(site,token,"/i/"+incident)
    assert status==200 and body.count(b"<main>")==body.count(b"</main>")==1
    return hashlib.sha256(body.split(b"<main>",1)[1].split(b"</main>",1)[0]).hexdigest()


def hashes(site,token,paths):
    result={}
    for path in paths:
        code,raw=request(site,token,path)
        assert code==200,(code,path)
        result[path]=hashlib.sha256(raw).hexdigest()
    return result


def run(mode,root):
    import prism
    assert prism.__version__=="0.10.0rc1"
    if mode=="seed":
        team,tokens,site,incident,plan=prepare(root/"legacy")
        site.recovery.approve(tokens["ben"],plan)
        recovery=site.recovery.start(tokens["alice"],plan,"incident","A",STOP,UP,incident=incident)
        site.recovery.review(tokens["ben"],recovery,"hold","alice")
        paths=[f"/i/{incident}",f"/recovery/runs/{recovery}/2.json",f"/recovery/runs/{recovery}/2.pdf"]
        info=dict(incident_content=incident_content(site,tokens["ben"],incident),incident=incident,plan=plan,recovery=recovery,tokens=tokens,exports=hashes(site,tokens["ben"],paths))
        (root/"private.json").write_text(json.dumps(info))
        (root/"private.json").chmod(0o600)
    else:
        info=json.loads((root/"private.json").read_bytes())
        site=Site(Team(root/"rollback/team.db"),URL)
        assert hashes(site,info["tokens"]["ben"],info["exports"])==info["exports"]
        assert all(request(site,info["tokens"]["eve"],url)[0]==403 for url in info["exports"])
    print("PASS",prism.__version__,mode)


if __name__=="__main__":
    run(sys.argv[1],Path(sys.argv[2]).resolve())
