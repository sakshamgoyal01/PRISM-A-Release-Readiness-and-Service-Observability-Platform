"""Disposable kind fixture only. No external sources or infrastructure credentials."""
import json
import os
import sqlite3
import ssl
import sys
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from wsgiref.simple_server import make_server

from prism.team import schedules
from prism.team.store import Team, transaction
from prism.team.web import Site

DIGEST="sha256:"+"a"*64
NODE=os.environ.get("NODE_NAME","shared")
VALUE=5 if NODE=="shared" else 11 if NODE.endswith("control-plane") else 22


def exporter():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            fields=parse_qs(urlsplit(self.path).query)
            name=fields["query"][0].split("{")[0]
            assert name==("shared_depth" if NODE=="shared" else "node_depth")
            observed=datetime.fromisoformat(fields["time"][0]).timestamp()
            print(json.dumps(dict(source=name,node=NODE,value=VALUE)),flush=True)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"status":"success","data":{"resultType":"matrix","result":[{
                "metric":{"__name__":name,"service":"orders","environment":"test","digest":DIGEST},
                "values":[[observed,str(VALUE)]]}]}}).encode())
        def log_message(self,*args):
            pass
    HTTPServer(("127.0.0.1",9881),Handler).serve_forever()


def central():
    team=Team("/data/team.db")
    site=Site(team,"https://prism-team.prism-monitoring.svc:8443")
    if not Path("/data/owner").exists():
        team.project("pilot","orders","pilot/orders")
        token=team.person("operator")
        team.grant("pilot","orders","operator","owner")
        cfg=dict(workspace="pilot",project="orders",service="orders",environment="test",report=None,commit="b"*40,digest=DIGEST,
                 sources=[dict(id=p,kind="prometheus",origin="http://127.0.0.1:9881",metric=p+"_depth",unit="jobs") for p in ("shared","node")])
        dep=site.sentinel.register(token,cfg)
        with transaction(team.path) as db:
            for place in ("node","shared"):
                schedules.change(site,db,token,schedules.deployment(db,dep),dict(action="enable",source=place,placement=place,interval=3600))
        Path("/data/owner").write_text(token)
    threading.Thread(target=exporter,daemon=True).start()
    server=make_server("0.0.0.0",8443,site)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/tls/tls.crt","/tls/tls.key")
    server.socket=tls.wrap_socket(server.socket,server_side=True)
    server.serve_forever()


if __name__=="__main__":
    if sys.argv[1]=="exporter":
        exporter()
    elif sys.argv[1]=="wait-node":
        import socket
        import time
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1",9881),1):
                    break
            except OSError:
                time.sleep(1)
        os.execvp("prism-worker",["prism-worker",*sys.argv[2:]])
    elif sys.argv[1]=="central":
        central()
    elif sys.argv[1]=="enroll":
        team=Team("/data/team.db")
        with transaction(team.path) as db:
            sid=db.execute("SELECT id FROM schedules WHERE placement='node'").fetchone()[0]
        print(schedules.enroll(Site(team,"http://localhost"),Path("/data/owner").read_text(),sid,sys.argv[2]))
    elif sys.argv[1] == "sample-count":
        with sqlite3.connect("/data/team.db") as db:
            print(db.execute("SELECT count(*) FROM samples").fetchone()[0])
    else:
        with sqlite3.connect("/data/team.db") as db:
            records=db.execute("SELECT node,json_extract(o.result,'$.observation.value'),a.key FROM samples a JOIN observations o USING(seq) ORDER BY node").fetchall()
            print(records,flush=True)
            assert [val for node,val,key in records]==[5,11,22] and len(set(k for n,v,k in records))==3
