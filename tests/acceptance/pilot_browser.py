"""Real Chrome against a disposable copy of the installed governance fixture."""
import json
import os
import sys
import time
from datetime import datetime,timedelta,timezone
from pathlib import Path
from phase5_browser import listener
from phase9 import command
from workspace_browser import session as workspace_session
from prism.infra.shared import changes
from prism.team.store import Team


def run(case,out):
    out.mkdir(mode=0o700)
    d=json.loads((case/"browser-private.json").read_bytes())
    cli=Path(sys.executable).with_name("prism-team")
    db=out/"instance/team.db"
    command(cli,"--db",d["db"],"backup-pilot",out/"backup")
    command(cli,"--db",db,"restore-pilot",out/"backup")
    team=Team(db)
    token=d["tokens"]
    new=team.read(token["alice"],d["changed"])
    key=next(k for k,item in changes(json.loads(new["body"])) if item["approval"]=="pending")
    origin="http://127.0.0.1:18792"
    path=origin+"/pilots/"+d["pid"]
    cmd=[cli.with_name("prism"),"ui","--db",db,"--no-browser","--port","18792"]
    for stage in ("first","restart"):
        with listener(cmd,origin,os.environ,out/(stage+".log")):
            from playwright.sync_api import sync_playwright
            with sync_playwright() as driver:
                browser=driver.chromium.launch(channel="chrome")
                def session(actor):
                    return workspace_session(browser,origin,actor,token[actor],unified=True)
                alice,pat,ben,eve=[session(actor) for actor in ("alice","pat","ben","eve")]
                reviewer=ben.new_page()
                if stage=="first":
                    deadline=datetime.now(timezone.utc)+timedelta(seconds=10)
                    token["shortlived"]=team.person("shortlived",deadline.isoformat())
                    team.grant("release","widget","shortlived","reviewer")
                    established=session("shortlived")
                    audit_page=established.new_page()
                    assert audit_page.goto(path+"/audit").status==200
                    time.sleep(max(0,(deadline-datetime.now(timezone.utc)).total_seconds())+.1)
                    assert audit_page.reload().status==401
                    established.close()
                    page=alice.new_page()
                    page.goto(origin)
                    page.get_by_role("navigation").get_by_role("link",name="Governance").click()
                    page.locator(f'main a[href="/pilots/{d["pid"]}"]').click()
                    page.get_by_label("Shared report ID").fill(d["changed"])
                    page.get_by_label("Change key").fill(key)
                    page.get_by_role("button",name="Submit production revision").click()
                    assert not team.approvals(token["ben"],d["changed"])
                    reviewer.goto(origin+"/r/"+d["changed"])
                    reviewer.get_by_role("button",name="Approve this change").click()
                    assert "approved by ben" in reviewer.locator("main").inner_text()
                    reviewer.screenshot(path=str(out/"approval.png"),full_page=True)
                    reviewer.goto(path)
                    reviewer.get_by_role("button",name="Record access review").click()
                    operator=pat.new_page()
                    operator.goto(path)
                    for control,filename in (("sharing","sharing.json"),("restore","restore.json"),("rollback","rollback.json")):
                        receipt=operator.locator("form").filter(has=operator.get_by_role("button",name="Record exercise receipt"))
                        receipt.locator('select[name="control"]').select_option(control)
                        receipt.get_by_label("Observed result").select_option("PASS")
                        receipt.get_by_label("Private exercise evidence",exact=False).fill((case/filename).read_text())
                        receipt.get_by_role("button",name="Record exercise receipt").click()
                    operator.get_by_role("button",name="Prepare linked retest").click()
                    operator.get_by_role("button",name="Resume evaluation").click()
                    signed=operator.url
                    reviewer.goto(signed)
                    reviewer.get_by_role("button",name="Sign this revision").click()
                    reviewer.get_by_role("heading",name="Signed decision").wait_for()
                    with reviewer.expect_download() as pending:
                        reviewer.get_by_role("link",name="Export review JSON").click()
                    pending.value.save_as(out/"signed.json")
                    data=json.loads((out/"signed.json").read_bytes())
                    assert data["signature"]["actor"]=="ben" and data["report"]["scope"]["report"]==d["changed"]
                    assert data["report"]["parent"]==d["second"] and data["report"]["decision"]=="PASS"
                    assert "PASS" in reviewer.locator("main").inner_text()
                    reviewer.screenshot(path=str(out/"signed.png"),full_page=True)
                else:
                    reviewer.goto(signed)
                    reviewer.get_by_role("heading",name="Signed decision").wait_for()
                    assert ben.request.get(signed+".json").body()==(out/"signed.json").read_bytes()
                    reviewer.screenshot(path=str(out/"reopened.png"),full_page=True)
                assert eve.request.get(path+"/audit").status==403 and eve.request.get(signed+".json").status==403
                browser.close()
    print("PASS Chrome submission, approval, signing, export, denial and restart",signed)


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
