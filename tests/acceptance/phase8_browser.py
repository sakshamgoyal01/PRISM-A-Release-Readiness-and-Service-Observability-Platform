"""Real Chrome review, restricted downloads, corrective retest and saved report after restart."""
import json
import workspace_browser as workspace
import os
import subprocess
import sys
from pathlib import Path

from phase5_browser import listener
from phase8 import FIX,STOP,UP,prepare,register


def run(work):
    work.mkdir(mode=0o700)
    team,tokens,_,incident,pid=prepare(work/"case")
    origin="http://127.0.0.1:18782"
    cmd=[Path(sys.executable).parent/"prism-team","--db",team.path,"serve","--origin",origin,"--port","18782"]
    def download(page,name,stage):
        with page.expect_download() as pending:
            page.get_by_role("link",name="Download "+name.upper()).click()
        out=work/(stage+"."+name)
        pending.value.save_as(out)
        return out
    for stage in ("initial","restarted"):
        with listener(workspace.command(cmd,origin),origin,os.environ,work/(stage+".log")):
            from playwright.sync_api import sync_playwright
            with sync_playwright() as driver:
                browser=driver.chromium.launch(channel="chrome")
                def session(actor):
                    return workspace.session(browser,origin,actor,tokens[actor])
                alice,ben,eve=(session(actor) for actor in ("alice","ben","eve"))
                operator=alice.new_page()
                reviewer=ben.new_page()
                if stage=="initial":
                    plan=origin+"/recovery/plans/"+pid
                    reviewer.goto(plan)
                    reviewer.get_by_role("button",name="Approve plan version").click()
                    operator.goto(plan)
                    operator.get_by_label("Simulated interruption").fill(STOP.removesuffix("Z"))
                    operator.get_by_label("Simulated validated availability").fill(UP.removesuffix("Z"))
                    operator.get_by_role("button",name="Restore and record run").click()
                    operator.get_by_text("RPO MISS",exact=True).wait_for()
                    original=operator.url
                    reviewer.goto(original)
                    reviewer.get_by_label("Follow-up owner").fill("alice")
                    reviewer.get_by_role("button",name="Save review").click()
                    reviewer.get_by_role("heading",name="Corrective action").wait_for()
                    reviewer.screenshot(path=str(work/"reviewed-miss.png"),full_page=True)
                    raw=download(reviewer,"json","original").read_bytes()
                    pdf=download(reviewer,"pdf","original").read_bytes()
                    subprocess.run(["pdfdetach","-savefile","report.json","-o",work/"attached.json",work/"original.pdf"],check=True)
                    assert (work/"attached.json").read_bytes()==raw
                    old=json.loads(raw)
                    assert (old["rto"]["observed_minutes"],old["rpo"]["observed_minutes"],old["reviewer"])==(47,18,"ben")
                    for suffix in ("","/2.json","/2.pdf"):
                        assert eve.request.get(original+suffix).status==403
                    v2=json.loads((FIX/"plan.json").read_bytes())
                    v2.update(version=2,rpo_minutes=20)
                    config=work/"plan2.json"
                    config.write_text(json.dumps(v2))
                    newpid=register(team,tokens["alice"],config)
                    reviewer.goto(origin+"/recovery/plans/"+newpid)
                    reviewer.get_by_role("button",name="Approve plan version").click()
                    operator.goto(original)
                    operator.locator('select[name="backup"]').select_option("B")
                    operator.get_by_label("Simulated validated availability").fill(UP.removesuffix("Z"))
                    operator.get_by_role("button",name="Run linked retest").click()
                    operator.get_by_text("RPO PASS",exact=True).wait_for()
                    retest=operator.url
                    reviewer.goto(retest)
                    reviewer.locator('select[name="handback"]').select_option("return")
                    reviewer.get_by_role("button",name="Save review").click()
                    current=json.loads(download(reviewer,"json","retest").read_bytes())
                    assert current["rpo"]["observed_minutes"]==5 and current["revision"]==2
                    assert current["plan_id"]==pid and current["retest_of"]==old["corrective_action"]["id"]
                    reviewer.screenshot(path=str(work/"reviewed-retest.png"),full_page=True)
                else:
                    reviewer.goto(original)
                    assert download(reviewer,"json","reopened").read_bytes()==raw
                    assert download(reviewer,"pdf","reopened").read_bytes()==pdf
                    reviewer.get_by_text("RPO MISS",exact=True).wait_for()
                    reviewer.get_by_role("link",name="Retest "+current["id"]).wait_for()
                    reviewer.screenshot(path=str(work/"reopened-original.png"),full_page=True)
                    reviewer.goto(retest)
                    assert json.loads(download(reviewer,"json","reopened-retest").read_bytes())==current
                    reviewer.get_by_role("link",name="Original recovery report").click()
                    assert reviewer.url==original
                    reviewer.get_by_text("RPO MISS",exact=True).wait_for()
                browser.close()
    print("PASS real Chrome",original,retest,"both revision 2; saved exports match across restart")
if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
