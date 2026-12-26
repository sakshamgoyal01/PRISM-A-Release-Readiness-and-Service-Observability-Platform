"""Two separate node processes, real serialized collector protocol, injected WSGI and metric transport."""
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch
from continuous import START, clock, setup, rows, respond
from prism.team import worker, schedules
from prism.team.store import Team, transaction
from prism.team.web import Site


def child(node):
    site=Site(Team("team.db",clock=clock),"https://team.test")
    site.sentinel.clock=clock
    class Opener:
        def open(self,req,timeout):
            raw=req.data
            env={"REQUEST_METHOD":"POST","PATH_INFO":"/collector","HTTP_AUTHORIZATION":req.get_header("Authorization"),
                 "CONTENT_TYPE":"application/json","CONTENT_LENGTH":str(len(raw)),"wsgi.input":io.BytesIO(raw)}
            status=[]
            data=b"".join(site(env,lambda s,h:status.append(s)))
            assert status[0].startswith("200"),data
            if node=="node-b" and json.loads(raw)["action"]=="submit" and not Path("lost").exists():
                Path("lost").touch()
                raise TimeoutError("fixture lost accepted response")
            return io.BytesIO(data)
    def metric(url,src):
        result=respond(url,src)
        result["data"]["result"][0]["values"][0][1]="11" if node=="node-a" else "22"
        return result
    with patch.object(worker,"build_opener",return_value=Opener()),patch.object(worker.monitoring,"get_json",metric):
        worker.main(["--team-origin","https://team.test","--node",node,"--spool",node+".json","--once"])


def run(work):
    work.mkdir()
    os.chdir(work)
    Path("clock").write_text(START.isoformat())
    site,t,ids=setup("http://127.0.0.1:9899")
    with transaction(site.team.path) as db:
        schedules.change(site,db,t["alice"],schedules.deployment(db,ids[0]),dict(action="enable",placement="node",source="depth",interval=60))
        sid=db.execute("SELECT id FROM schedules").fetchone()[0]
    for node in ("node-a","node-b"):
        token=schedules.enroll(site,t["alice"],sid,node)
        keyfile=Path(node+".key")
        keyfile.touch(mode=0o600)
        keyfile.write_text(token)
        cmd=[sys.executable,str(Path(__file__).resolve()),"child",node]
        env=dict(os.environ,PRISM_NODE_KEY_FILE=str(keyfile))
        result=subprocess.run(cmd,env=env)
        assert result.returncode==(0 if node=="node-a" else 77)
        if result.returncode:
            assert subprocess.run(cmd,env=env).returncode==0
        keyfile.unlink()
    values=rows("SELECT node,json_extract(o.result,'$.observation.value'),key FROM samples a JOIN observations o USING(seq) ORDER BY node")
    assert [(n,v) for n,v,k in values]==[("node-a",11),("node-b",22)] and len(Path("requests.jsonl").read_text().splitlines())==2
    print("Two process fixture; two source requests; one response lost; one replay; two persisted identities",values)

if __name__=="__main__":
    if sys.argv[1]=="child":
        try: child(sys.argv[2])
        except TimeoutError: sys.exit(77)
    else:
        run(Path(sys.argv[1]).resolve())
