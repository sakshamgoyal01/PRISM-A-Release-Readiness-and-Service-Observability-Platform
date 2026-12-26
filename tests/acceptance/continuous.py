"""Installed worker rehearsal. --http runs a real TCP source. Default uses the same responder in process."""
import argparse
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from prism.team import monitoring, schedules, worker
from prism.team.store import Team, transaction
from prism.team.web import Site

START=datetime(2030,1,1,10,tzinfo=timezone.utc)
DIGEST="sha256:"+"a"*64

def clock():
    return datetime.fromisoformat(Path("clock").read_text())

def respond(url,source=None):
    fields=parse_qs(urlsplit(url).query)
    with open("requests.jsonl","a") as f:
        f.write(json.dumps({"path":urlsplit(url).path,"at":clock().isoformat()})+"\n")
    if Path("down").exists():
        if source is None:
            time.sleep(2.3)
        raise TimeoutError
    return {"status":"success","data":{"resultType":"matrix","result":[{
        "metric":{"service":"orders","environment":"production","digest":DIGEST,"__name__":"orders_depth"},
        "values":[[monitoring.utc(fields["time"][0]).timestamp(),"7"]]}]}}

class Source(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            data=json.dumps(respond(self.path)).encode()
        except TimeoutError:
            try:
                self.send_error(504)
            except (BrokenPipeError,ConnectionResetError):
                pass
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(data)
    def log_message(self,*args):
        pass

def route(site,path,token,fields=None):
    status,body,_=route_with_headers(site,path,token,fields)
    return status,body

def route_with_headers(site,path,token,fields=None):
    raw=urlencode(fields or {}).encode()
    env={"HTTP_AUTHORIZATION":"Bearer "+token,"PATH_INFO":path,"REQUEST_METHOD":"POST" if fields else "GET",
         "HTTP_ORIGIN":site.url,"CONTENT_LENGTH":str(len(raw)),"wsgi.input":io.BytesIO(raw)}
    response=[]
    body=b"".join(site(env,lambda status,headers:response.append((status,dict(headers)))))
    status,headers=response[0]
    return int(status[:3]),body.decode(),headers

def setup(url):
    team=Team("team.db",clock=clock)
    site=Site(team,"http://localhost")
    site.sentinel.clock=clock
    tokens={p:team.person(p,(START+timedelta(hours=2)).isoformat()) for p in ("alice","ben","eve")}
    ids=[]
    for w,actor in (("acme","alice"),("other","eve")):
        team.project(w,"orders",w+"/orders")
        team.grant(w,"orders",actor,"owner")
        ids.append(site.sentinel.register(tokens[actor],dict(workspace=w,project="orders",service="orders",environment="production",
            digest=DIGEST,commit="b"*40,report=None,sources=[dict(id="depth",kind="prometheus",origin=url,metric="orders_depth",unit="jobs")])))
    team.grant("acme","orders","ben","reviewer")
    return site,tokens,ids

def worker_process(http,crash=False):
    # The test injects only time, transport (when selected), and the crash point into the installed command.
    hooks=Path("hooks").resolve()
    hooks.mkdir(exist_ok=True)
    hook=hooks/"sitecustomize.py"
    if not hook.exists():
        hook.write_text("""import os
from continuous import clock,respond
from prism.team import worker
from prism.team.web import Site
original=Site.__init__
def configure(self,*args,**kwargs):
    original(self,*args,**kwargs)
    self.team.clock=self.sentinel.clock=clock
    if os.environ['FIXTURE_HTTP']=='0':
        self.sentinel.get=respond
Site.__init__=configure
tick=worker.tick
if os.environ['FIXTURE_CRASH']=='1':
    worker.tick=lambda sentinel,collector:tick(sentinel,collector,lambda:os._exit(77))
""")
    env=dict(os.environ,PYTHONPATH=os.pathsep.join([str(hooks),str(Path(__file__).resolve().parent)]),
             FIXTURE_HTTP=str(int(http)),FIXTURE_CRASH=str(int(crash)))
    return subprocess.run([Path(sys.executable).with_name("prism-worker"),"--db","team.db","--once"],env=env).returncode

def rows(query):
    with sqlite3.connect("team.db") as db:
        return db.execute(query).fetchall()

def count():
    return len(Path("requests.jsonl").read_text().splitlines()) if Path("requests.jsonl").exists() else 0

def exercise(http):
    server=None
    if http:
        server=ThreadingHTTPServer(("127.0.0.1",0),Source)
        threading.Thread(target=server.serve_forever,daemon=True).start()
    origin="http://127.0.0.1:"+str(server.server_port if server else 9899)
    def advance(minutes):
        Path("clock").write_text((START+timedelta(minutes=minutes)).isoformat())
    advance(0)
    site,t,ids=setup(origin)
    if not http: site.sentinel.get=respond
    path="/s/"+ids[0]+"/schedules"
    def form(action):
        status,html=route(site,path,t["alice"])
        assert status==200,html
        return dict(csrf=re.search('name="csrf" value="([^"]+)"',html)[1],source="depth",placement="shared",interval="60",action=action)
    def change(action):
        before=rows("SELECT action FROM collection_audit ORDER BY rowid")
        reads=count()
        status,body,headers=route_with_headers(site,path,t["alice"],form(action))
        assert status==303,(status,body)
        assert headers["Location"]==path
        for _ in range(2):  # Follow the redirect, then reload the resulting GET.
            status,html=route(site,headers["Location"],t["alice"])
            assert status==200 and ("Disable collection" if action=="enable" else "Enable collection") in html
        assert rows("SELECT action FROM collection_audit ORDER BY rowid")==before+[(action,)]
        assert count()==reads
    assert worker_process(http)==0 and count()==0
    assert route(site,path,t["eve"])[0]==403 and route(site,path,t["eve"],form("enable"))[0]==403
    assert route(site,path,t["ben"],form("enable"))[0]==403
    change("enable")
    assert worker_process(http,True)==77 and count()==1
    assert rows("SELECT state FROM samples")==[("stored",)]
    assert worker_process(http)==0 and count()==1
    advance(1)
    with ThreadPoolExecutor(2) as ex:
        assert list(ex.map(worker_process,[http,http]))==[0,0]
    assert count()==2 and rows("SELECT COUNT(DISTINCT key),COUNT(DISTINCT seq) FROM samples")==[(2,2)]
    change("disable")
    advance(3)
    assert worker_process(http)==0 and count()==2
    saved="/s/"+ids[0]+"/saved"
    status,html=route(site,saved,t["ben"])
    assert status==200 and "7.0 jobs" in html and count()==2
    csrf=re.search('name="csrf" value="([^"]+)"',html)[1]
    assert route(site,"/s/"+ids[0]+"/refresh",t["ben"],dict(csrf=csrf))[0]==200 and count()==3
    assert route(site,"/s/"+ids[1]+"/saved",t["eve"])[0]==200 and count()==3
    print("First milestone PASS: 0 idle; 1 accepted before crash; 1 after replay; 2 after overlap; 2 disabled/saved; 3 after Refresh")
    change("enable")
    Path("down").touch()
    advance(10)
    assert worker_process(http)==0 and count()==4
    assert sorted(r[0] for r in rows("SELECT reason FROM collection_gaps"))==["source fetch failed","worker unavailable"]
    Path("down").unlink()
    advance(120)
    assert worker_process(http)==0 and count()==4 and route(site,path,t["alice"])[0]==403
    advance(121)
    t["alice"]=site.team.person("alice")
    assert worker_process(http)==0 and count()==4
    change("disable");change("enable")
    site.team.grant("acme","orders","alice","revoked")
    assert worker_process(http)==0 and count()==4
    advance(1442)
    t["ben"]=site.team.person("ben")
    status,html=route(site,saved,t["ben"])
    assert status==200 and rows("SELECT COUNT(*) FROM samples WHERE state='expired'")==[(2,)]
    expired=[json.loads(v[0]) for v in rows("SELECT o.result FROM observations o JOIN samples s USING(seq) WHERE state='expired'")]
    assert all(r["observation"] is None for r in expired)
    print("Grant boundaries, direct access, retained metadata, history gaps PASS")
    print("Samples",rows("SELECT state,observed,fetched,delivered FROM samples"))
    print("Audit",rows("SELECT actor,action,at FROM collection_audit"))
    if server: server.shutdown()

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("work");p.add_argument("--http",action="store_true")
    args=p.parse_args()
    Path(args.work).mkdir()
    os.chdir(args.work)
    exercise(args.http)
