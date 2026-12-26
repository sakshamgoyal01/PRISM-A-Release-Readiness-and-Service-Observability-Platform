"""Chrome sessions against installed TLS host and disposable real monitoring backends."""
from pathlib import Path
import os
import sys
import json
import subprocess
import signal
import time
from urllib.request import urlopen

from playwright.sync_api import sync_playwright
from phase5_browser import listener
from phase6 import provision
from workspace_browser import session
from prism.team.sentinel import Sentinel


def run(work):
    work.mkdir(mode=0o700)
    db,tokens,config,_,_=provision(work/"fixture")
    dep=Sentinel(db).register(tokens["alice"],dict(config,sources=[]))
    key,cert=work/"key.pem",work/"server.pem"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
                    "-addext","subjectAltName=DNS:localhost","-keyout",key,"-out",cert],check=True,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    os.environ["SSL_CERT_FILE"]=str(cert)
    origin="https://localhost:18643"
    host=[Path(sys.executable).with_name("prism-host"),"--bind","127.0.0.1","--origin",origin,"--db",db.path,"--cert",cert,"--key",key]
    for stage in ("setup","restart"):
        with listener(host,origin+"/readyz",os.environ,work/(stage+".log")) as process, sync_playwright() as pw:
            browser=pw.chromium.launch(channel="chrome")
            owner=session(browser,origin,"alice",tokens["alice"],True,ignore_https_errors=True)
            reviewer=session(browser,origin,"ben",tokens["ben"],True,ignore_https_errors=True)
            page=owner.new_page()
            page.goto(origin+"/services")
            page.get_by_role("link",name="Connect monitoring endpoint").click()
            if stage=="setup":
                for provider,address in (("prometheus","http://127.0.0.1:19090"),("grafana","http://127.0.0.1:13000")):
                    form=page.locator("form.endpoint-form").first
                    form.locator('[name=provider]').select_option(provider)
                    for name,value in (("id",provider),("origin",address),("job","prism-demo"),("instance","localhost:9090")):
                        if name=="job":
                            form.locator("summary").click()
                        form.locator(f'[name={name}]').fill(value)
                    if provider=="grafana":
                        form.locator("[name=datasource_uid]").fill("prism-demo")
                    form.get_by_role("button",name="Test and connect").click()
                    page.get_by_role("heading",name=provider+" · On demand",exact=True).wait_for()
                page.get_by_role("button",name="Enable collection").first.click()
                worker_pid=int(subprocess.check_output(["pgrep","-P",str(process.pid)]).strip())
                os.kill(worker_pid,signal.SIGSTOP)
                try:
                    time.sleep(32)
                    assert owner.request.get(origin+"/readyz").status==503
                    page.reload()
                    assert "heartbeat overdue" in page.locator("main").inner_text()
                    page.screenshot(path=str(work/"collector-overdue.png"))
                finally:
                    os.kill(worker_pid,signal.SIGCONT)
                for _ in range(15):
                    if owner.request.get(origin+"/readyz").status==200:
                        break
                    time.sleep(1)
                assert owner.request.get(origin+"/readyz").status==200
            detail=reviewer.new_page()
            detail.goto(origin+"/s/"+dep+"/saved")
            assert "1.0 status" in detail.locator("main").inner_text()
            detail.goto(origin+"/r/"+config["report"])
            assert config["commit"] in detail.locator("main").inner_text()
            page.keyboard.press("Tab")
            assert page.locator(":focus-visible").count()
            page.screenshot(path=str(work/(stage+".png")))
            detail.goto(origin+"/members")
            assert not detail.get_by_role("button",name="Save project access").count()
            page.goto(origin+"/members")
            if stage=="restart":
                page.get_by_label("Account").fill("ben")
                page.locator('form').filter(has=page.get_by_role("button",name="Save project access")).locator('select[name="role"]').select_option("revoked")
                page.get_by_role("button",name="Save project access").click()
                assert detail.goto(origin+"/r/"+config["report"]+"/export").status==403
            browser.close()
    print("PASS real TLS host, two Chrome sessions, direct and Grafana-backed samples, restart and revocation")


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
