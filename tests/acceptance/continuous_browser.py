"""Real installed workspace, Chrome controls, independent worker CLI and local HTTP source."""
import json
import os
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from phase5_browser import listener
from phase7_fixture import BACKUPS, Gateway
from playwright.sync_api import sync_playwright
from workspace_browser import session
from prism.team import incidents
from prism.team.store import Team
from prism.team.web import Site


def run(work,width):
    work.mkdir(mode=0o700)
    db=work/"team.db"
    team=Team(db)
    target="http://127.0.0.1:18680"
    site=Site(team,target)
    tokens={k:team.person(k) for k in ("alice","ben","eve")}
    for w,actor in (("acme","alice"),("other","eve")):
        team.project(w,"orders",w+"/orders")
        team.grant(w,"orders",actor,"owner")
    team.grant("acme","orders","ben","reviewer")
    calls=Gateway()
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            packet=calls.get(self.path,src)
            with (work/"requests.jsonl").open("a") as stream:
                print(json.dumps({"path":self.path.split("?")[0],"observed":packet["observed_at"]}),file=stream)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(packet).encode())
        def log_message(self,*args):
            pass
    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
        src=dict(BACKUPS[0],origin="http://127.0.0.1:"+str(server.server_port),deadline="00:00")
        threading.Thread(target=server.serve_forever,daemon=True).start()
        incidents.approve(team,tokens["alice"],"acme","orders","oncall","recording",None,site.sentinel.clock)
        dep=site.sentinel.register(tokens["alice"],dict(workspace="acme",project="orders",service="orders",environment="prod",
            digest="sha256:"+"b"*64,commit="a"*40,report=None,sources=[src],alert_route="oncall"))
        bin=Path(sys.executable).parent
        def tick():
            subprocess.run([bin/"prism-worker","--db",db,"--once"],check=True)
        with sync_playwright() as pw:
            record=None
            for stage in ("initial","restart"):
                with listener([bin/"prism","ui","--db",db,"--no-browser","--port","18680"],target,os.environ,work/(stage+".log")):
                    browser=pw.chromium.launch(channel="chrome")
                    identity="alice" if stage=="initial" else "ben"
                    context=session(browser,target,identity,tokens[identity],unified=True,viewport={"width":width,"height":850})
                    page=context.new_page()
                    page.goto(target+"/services")
                    page.get_by_role("link",name="orders · saved evidence").click()
                    page.get_by_role("link",name="Collection schedules").click()
                    if stage=="initial":
                        page.get_by_role("button",name="Enable collection").click()
                        tick()
                        page.reload()
                        with sqlite3.connect(db) as conn:
                            stamp=conn.execute("SELECT observed FROM samples").fetchone()[0]
                            record=conn.execute("SELECT id FROM incidents").fetchone()[0]
                        assert stamp in page.locator("main").inner_text() and len(calls.calls)==1
                        page.screenshot(path=work/"enabled.png",full_page=True)
                        page.get_by_role("button",name="Disable collection").click()
                        page.reload()
                        page.get_by_role("button",name="Enable collection").wait_for()
                        tick()
                        assert len(calls.calls)==1
                    else:
                        assert page.get_by_role("button",name="Enable collection").count()==0
                        assert stamp in page.locator("main").inner_text() and len(calls.calls)==2
                    page.get_by_role("link",name="Saved observations").click()
                    assert page.locator(f'a[href="/i/{record}"]').count()==1
                    if stage=="initial":
                        page.get_by_role("button",name="Refresh").click()
                    page.screenshot(path=work/(stage+"-saved.png"),full_page=True)
                    denied=session(browser,target,"eve",tokens["eve"],unified=True)
                    assert denied.request.get(target+"/s/"+dep+"/schedules").status==403
                    assert len(calls.calls)==2
                    browser.close()
        server.shutdown()
        print("PASS",width,"px; incident",record,"observed",stamp,"source requests",len(calls.calls))

if __name__=="__main__":
    run(Path(sys.argv[1]).resolve(),int(sys.argv[2]))
