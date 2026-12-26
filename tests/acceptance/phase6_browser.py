"""Installed team server + real local HTTP sources + isolated Chrome sessions, no live source."""
import json
import workspace_browser as workspace
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from phase5_browser import listener
from phase6 import Sources, provision


def run(work):
    work.mkdir(mode=0o700)
    calls = Sources()
    actors_db = work/"team"
    bin_dir = Path(sys.executable).parent
    target = "http://127.0.0.1:18612"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def do_GET(self):
            kinds = {"/api/v1/query":("rate","prometheus"),"/v1/alerts/history":("events","alert-history"),
                     "/v1/alerts/active":("active","active-alerts")}
            source,kind = kinds[urlsplit(self.path).path]
            data = calls.get(self.path,dict(id=source,kind=kind))
            with (work/"requests.jsonl").open("a") as f:
                print(json.dumps(calls.calls[-1]),file=f)
            if source=="rate" and len(calls.calls)>3:
                time.sleep(2.5)
            raw = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Length",str(len(raw)))
            self.end_headers()
            try:
                self.wfile.write(raw)
            except (BrokenPipeError,ConnectionResetError):
                pass

    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as provider:
        threading.Thread(target=provider.serve_forever,daemon=True).start()
        team,tokens,config,recent,_ = provision(actors_db,"http://127.0.0.1:"+str(provider.server_port))
        cfg = work/"service.json"
        cfg.write_text(json.dumps(config))
        command = [bin_dir/"prism-team","--db",team.path]
        id = subprocess.check_output([*command,"register-service",cfg],text=True,
                                     env=dict(os.environ,PRISM_TEAM_TOKEN=tokens["alice"])).strip()
        srv = [*command,"serve","--port","18612","--origin",target]
        path = target+"/s/"+id
        from playwright.sync_api import sync_playwright
        with sync_playwright() as driver:
            for stage in ("initial","restarted"):
                with listener(workspace.command(srv,target),target,os.environ,work/(stage+".log")):
                    browser = driver.chromium.launch(channel="chrome")
                    denied = workspace.session(browser,target,"eve",tokens["eve"])
                    previous = len(calls.calls)
                    assert denied.request.get(path).status==403
                    assert len(calls.calls)==previous
                    denied.close()
                    session = workspace.session(browser,target,"ben",tokens["ben"])
                    page = session.new_page()
                    if stage=="initial":
                        page.goto(target)
                        assert len(calls.calls)==0
                        if os.environ.get("PRISM_TEST_WORKSPACE"):
                            page.get_by_role("link",name="Services",exact=True).click()
                            assert len(calls.calls)==0
                            page.get_by_role("link",name="Open and observe").click()
                        else:
                            page.get_by_role("link",name="release/widget · checkout (production)").click()
                        assert len(calls.calls)==3
                        page.get_by_text("Deployment identifiers and scan",exact=True).click()
                        body = page.locator("main").inner_text()
                        assert all(v in body for v in (config["report"],config["digest"],config["commit"],"12.5 requests/s"))
                        page.screenshot(path=str(work/"open.png"),full_page=True)
                        page.get_by_role("button",name="Refresh").click()
                        assert len(calls.calls)==6 and "stale at fetch" in page.locator("main").inner_text()
                        page.screenshot(path=str(work/"refresh.png"),full_page=True)
                        page.get_by_text("Recent saved observations",exact=True).click()
                        page.get_by_role("link",name="Saved evidence").click()
                    else:
                        page.goto(path+"/saved")
                        assert "stale at fetch" in page.locator("main").inner_text()
                        page.screenshot(path=str(work/"restart.png"),full_page=True)
                    page.get_by_role("heading", name="Observation history").wait_for()
                    assert page.get_by_role("table").get_by_text("12.5 requests/s",exact=True).first.is_visible()
                    session.close()
                    browser.close()
                    time.sleep(3)
                    assert len(calls.calls)==6
        provider.shutdown()
        print("PASS real browser; counts open 3, refresh 6, details/saved/close/restart 6",id)


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
