"""On a loopback-capable host, compare saved CLI evidence across two browser launches."""
import argparse
import json
import workspace_browser as workspace
import os
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

from phase5 import guard


@contextmanager
def listener(command, probe, env, log):
    with log.open("w") as stream:
        process = subprocess.Popen(command, env=env, stdout=stream, stderr=stream)
        try:
            for _ in range(150):
                if process.poll() is not None:
                    raise RuntimeError(f"Listener exited {process.returncode}; inspect {log}")
                try:
                    with urlopen(probe, timeout=.5) as response:
                        if response.status == 200:
                            break
                except HTTPError as e:
                    if e.code == 401:
                        break
                except (URLError,TimeoutError):
                    pass
                time.sleep(.1)
            else:
                raise RuntimeError(f"Listener readiness timeout; inspect {log}")
            yield process
        finally:
            process.terminate()
            process.wait(timeout=15)
            workspace.scrub(log)
    guard(log.read_bytes())


def main(work, product, out):
    out.mkdir(parents=True, exist_ok=True)
    obs = json.loads((work/"observed.json").read_bytes())
    tokens = json.loads((work/"browser-access.json").read_bytes())
    env = dict(os.environ,PRISM_HOME=str(work/"scanner"))
    ui = "http://127.0.0.1:18611"
    team = "http://127.0.0.1:18610"
    approvals = obs["approval"]
    for stage in ("initial","restarted"):
        team = ui
        with listener([product/"bin/prism","ui","--db",work/"server/team.db","--run",obs["folder"],
                       "--no-browser","--port","18611"],ui+"/_stcore/health",env,out/(stage+"-ui.log")):
            from playwright.sync_api import sync_playwright
            with sync_playwright() as p:
                browser = p.chromium.launch(channel="chrome")
                local = browser.new_page(viewport={"width":int(os.getenv("PRISM_TEST_VIEWPORT","1280")),"height":900})
                local.goto(workspace.private_link(out/(stage+"-ui.log")))
                local.goto(ui+"/?run="+obs["folder"])
                local.get_by_text("Infrastructure changes",exact=True).wait_for(timeout=30000)
                body = local.locator("body").inner_text()
                for token in (obs["folder"],obs["snapshot"],"aws_db_instance.orders","production","replace",
                              "data-platform","pending ben","partial","match","BLOCK","cloud-1","workloads.yaml:1"):
                    assert token in body,token
                guard(body.encode())
                local.screenshot(path=str(out/(stage+"-ui.png")),full_page=True)
                args = [obs["folder"],"release","widget","example/widget","--origin",team]
                preview = subprocess.check_output([product/"bin/prism-team","preview",*args],env=env)
                content, approval = preview.split(b"\n",1)[1].rsplit(b"\nApproval ",1)
                assert content == (work/"approved-export.json").read_bytes()
                upload_id = subprocess.check_output([product/"bin/prism-team","upload",*args,"--approve",
                                                     approval.strip().decode()],env=dict(env,PRISM_TEAM_TOKEN=tokens["alice"]))
                assert upload_id.decode().strip() == obs["shared"]
                for actor in ("alice","ben"):
                    session = workspace.session(browser,team,actor,tokens[actor],unified=True)
                    page = session.new_page()
                    url = team+"/r/"+obs["shared"]
                    page.goto(url)
                    text = page.locator("main").inner_text()
                    guard(text.encode())
                    for token in (obs["shared"],obs["snapshot"],"approved by ben","partial","match","aws_db_instance.orders"):
                        assert token in text,token
                    assert session.request.get(url+"/export").body() == content
                    assert session.request.get(url+"/approvals").json() == approvals
                    page.screenshot(path=str(out/(stage+"-"+actor+".png")),full_page=True)
                    if stage == "initial" and actor == "ben":
                        assert text.count("approved by ben") == 1
                        with page.expect_response(lambda r: r.url == url+"/action" and r.request.method == "POST") as response:
                            page.get_by_role("button",name="Approve this change").click()
                        assert response.value.status == 200, response.value.status
                        page.wait_for_load_state()
                        text = page.locator("main").inner_text()
                        assert text.count("approved by ben") == 2 and "Approve this change" not in text
                        after = session.request.get(url+"/approvals").json()
                        added = [entry for entry in after if entry not in approvals]
                        assert len(after) == len(approvals)+1 and len(added) == 1 and added[0]["actor"] == "ben", after
                        approvals = after
                        page.screenshot(path=str(out/(stage+"-ben-approved.png")),full_page=True)
                    elif stage == "restarted":
                        assert text.count("approved by ben") == 2 and "Approve this change" not in text
                    session.close()
                browser.close()
        print(stage,"PASS",obs["folder"],obs["shared"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for field in ("work","product","out"):
        parser.add_argument(field,type=Path)
    args = parser.parse_args()
    main(args.work.resolve(),args.product.resolve(),args.out.resolve())
