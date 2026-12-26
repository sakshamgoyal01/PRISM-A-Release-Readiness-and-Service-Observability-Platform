"""Real Chrome and HTTP against the installed team server. No live system targets."""
import json
import workspace_browser as workspace
import os
import subprocess
import sys
import threading
import time
from datetime import datetime,timedelta,timezone
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs,urlsplit
from phase5_browser import listener
from phase6 import provision
from phase7_fixture import BACKUPS,Gateway
from prism.team.store import transaction


def run(work):
    work.mkdir(mode=0o700)
    g=Gateway()
    sources=[dict(s) for s in BACKUPS]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            resource=parse_qs(urlsplit(self.path).query)["resource"][0]
            source=next(s for s in sources if s["resource"]==resource)
            raw=json.dumps(g.get(self.path,source)).encode()
            with (work/"requests.jsonl").open("a") as out:
                print(json.dumps(dict(resource=resource,path=self.path)),file=out)
            self.send_response(200)
            self.send_header("Content-Length",str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
    origin="http://127.0.0.1:18772"
    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as fixture:
        threading.Thread(target=fixture.serve_forever,daemon=True).start()
        team,tokens,config,_,_=provision(work/"case")
        deadline=(datetime.now(timezone.utc)-timedelta(minutes=15)).strftime("%H:%M")
        for s in sources:
            s.update(origin=f"http://127.0.0.1:{fixture.server_port}",deadline=deadline)
        cfg=work/"service.json"
        cfg.write_text(json.dumps(dict(config,sources=sources,alert_route="oncall")))
        env=dict(os.environ,PRISM_TEAM_TOKEN=tokens["alice"])
        cmd=[Path(sys.executable).parent/"prism-team","--db",team.path]
        subprocess.run([*cmd,"approve-alert","release","widget","oncall","recording"],check=True,env=env)
        dep=subprocess.check_output([*cmd,"register-service",cfg],env=env,text=True).strip()
        server=[*cmd,"serve","--origin",origin,"--port","18772"]
        from playwright.sync_api import sync_playwright
        with sync_playwright() as driver:
            browser=driver.chromium.launch(channel="chrome")
            for stage in ("initial","restart"):
                with listener(workspace.command(server,origin),origin,os.environ,work/(stage+".log")):
                    ben=workspace.session(browser,origin,"ben",tokens["ben"])
                    page=ben.new_page()
                    if stage=="initial":
                        page.goto(origin+"/s/"+dep)
                        with transaction(team.path) as db:
                            ids=[r[0] for r in db.execute("SELECT id FROM incidents ORDER BY resource")]
                        assert len(ids)==2
                        page.screenshot(path=str(work/"backup-jobs.png"),full_page=True)
                        page.get_by_role("button",name="Refresh").click()
                        for i in ids:
                            page.goto(origin+"/i/"+i)
                            if i==ids[0]:
                                page.get_by_label("Follow-up owner").fill("incident-oncall")
                            page.get_by_role("button",name="Acknowledge").click()
                            assert "Acknowledgement ben" in page.locator("main").inner_text()
                        g.mode="recovery"
                        g.stale={s["id"] for s in sources}
                        page.goto(origin+"/s/"+dep+"/saved")
                        page.get_by_role("button",name="Refresh").click()
                        for i in ids:
                            page.goto(origin+"/i/"+i)
                            page.get_by_role("button",name="Close incident").click()
                            assert "Closure requires fresh" in page.locator("main").inner_text()
                            page.screenshot(path=str(work/("stale-close-"+i+".png")),full_page=True)
                        g.stale.clear()
                        page.goto(origin+"/s/"+dep+"/saved")
                        page.get_by_role("button",name="Refresh").click()
                        for i in ids:
                            page.goto(origin+"/i/"+i)
                            page.get_by_role("button",name="Close incident").click()
                            assert "Closure ben" in page.locator("main").inner_text()
                    else:
                        page.goto(origin+"/s/"+dep+"/saved")
                        for i in ids:
                            page.goto(origin+"/i/"+i)
                            text=page.locator("main").inner_text()
                            assert all(s in text for s in ("Closure ben","Acknowledgement ben","follow-up owner","recovery evidence"))
                            if i==ids[0]:
                                assert "follow-up owner incident-oncall" in text
                            page.screenshot(path=str(work/("closed-"+i+".png")),full_page=True)
                    eve=workspace.session(browser,origin,"eve",tokens["eve"])
                    assert eve.request.get(origin+"/s/"+dep).status==403
                    assert eve.request.get(origin+"/i/"+ids[0]).status==403
                    assert eve.request.post(origin+"/i/"+ids[0],form={"action":"ack"}).status==403
                    eve.close()
                    ben.close()
                    time.sleep(1)
                    assert len(g.calls)==8
            browser.close()
        with transaction(team.path) as db:
            assert db.execute("SELECT count(*) FROM recorded_alerts").fetchone()[0]==2
        fixture.shutdown()
        print("PASS real Chrome",dep,*ids,"8 source requests, 2 recorded notifications")
if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
