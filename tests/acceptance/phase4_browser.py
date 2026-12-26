"""Real browser gate. Run after phase4.py on a loopback-capable host with Playwright + Chrome."""
import argparse
import json
import workspace_browser as workspace
import os
import re
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import urlopen


def rows(path, sql, *args):
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(sql, args)]


def new_head(work, product, env, url):
    """Commit a harmless change, advance the stand-in PR and share a scan of the new head."""
    from phase4_fixture import SPEC
    repo = work/SPEC["private"]
    git_env = dict(os.environ,GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM="1",GIT_AUTHOR_NAME="Fixture",
                   GIT_COMMITTER_NAME="Fixture",GIT_AUTHOR_EMAIL="fixture@example.invalid",
                   GIT_COMMITTER_EMAIL="fixture@example.invalid",GIT_AUTHOR_DATE="2026-12-03T00:00:00Z",
                   GIT_COMMITTER_DATE="2026-12-03T00:00:00Z")
    (repo/"browser-gate.txt").write_text("browser publish and rerun gate\n")
    subprocess.run(["git","add","browser-gate.txt"],cwd=repo,env=git_env,check=True)
    subprocess.run(["git","-c","commit.gpgsign=false","commit","-qm","browser gate"],cwd=repo,env=git_env,check=True)
    head = subprocess.check_output(["git","rev-parse","HEAD"],cwd=repo,text=True).strip()
    subprocess.run([product/"bin/prism-team","--db",work/"server/team.db","advance-fixture","release","widget","17",
                    repo,head],env=env,check=True)
    baseline = json.loads((work/"approved-export.json").read_bytes())["source_run"]
    scan = subprocess.run([product/"bin/prism","rerun",baseline,"--json"],env=env,capture_output=True,text=True)
    assert scan.returncode == 0, scan.stderr
    run = json.loads(scan.stdout)["run_id"]
    target = [run,"release","widget","example/widget","--origin",url]
    preview = subprocess.check_output([product/"bin/prism-team","preview",*target],env=env,text=True)
    approved = preview.rsplit("\nApproval ",1)[1].strip()
    shared = subprocess.check_output([product/"bin/prism-team","upload",*target,"--approve",approved],
                                     env=env,text=True).strip()
    return head, shared


def click(page, url, name):
    with page.expect_response(lambda r: r.url == url+"/action" and r.request.method == "POST") as response:
        page.get_by_role("button",name=name).click()
    assert response.value.status == 200, (name, response.value.status)
    page.wait_for_load_state()
    return page.locator("main").inner_text()


def main(work, product, out):
    out.mkdir(exist_ok=True)
    access=json.loads((work/"browser-access.json").read_text())
    expected=json.loads((work/"observed.json").read_text())
    url="http://127.0.0.1:18610"
    cmd=[str(product/"bin/prism-team"),"--db",str(work/"server/team.db"),"serve","--port","18610","--origin",url]
    for stage in ("initial","restarted"):
        with (out/(stage+".log")).open("w") as log:
            server=subprocess.Popen(workspace.command(cmd,url),stdout=log,stderr=log)
            try:
                for _ in range(100):
                    if server.poll() is not None:
                        raise RuntimeError("Team listener exited before browser connection. See "+str(log.name))
                    try:
                        with urlopen(url,timeout=.5) as ready:
                            if ready.status==200: break
                    except HTTPError as e:
                        if e.code==401:
                            break
                    except URLError:
                        time.sleep(.1)
                else:
                    raise RuntimeError("Team listener failed to become ready.")
                if stage == "initial":
                    # Exercise the real installed upload client across HTTP with the previewed destination.
                    env = dict(os.environ, PRISM_HOME=str(work/"scanner"), PRISM_TEAM_TOKEN=access["tokens"]["alice"])
                    baseline = json.loads((work/"approved-export.json").read_bytes())["source_run"]
                    scan = subprocess.run([product/"bin/prism","rerun",baseline,"--json"],env=env,
                                          capture_output=True,text=True)
                    assert scan.returncode == 0, scan.stderr
                    fresh = json.loads(scan.stdout)["run_id"]
                    target = [fresh,"release","widget","example/widget","--origin",url]
                    preview = subprocess.check_output([product/"bin/prism-team","preview",*target],env=env,text=True)
                    expected_origin,rest = preview.split("\n",1)
                    raw,approved = rest.rsplit("\nApproval ",1)
                    assert expected_origin == url
                    shared = subprocess.check_output([product/"bin/prism-team","upload",*target,"--approve",approved.strip()],
                                                     env=env,text=True).strip()
                from playwright.sync_api import sync_playwright
                with sync_playwright() as p:
                    browser=p.chromium.launch(channel="chrome")
                    for actor in ("alice","ben"):
                        context=workspace.session(browser,url,actor,access["tokens"][actor],
                                                    viewport={"width":1280,"height":960})
                        page=context.new_page()
                        page.goto(url+"/")
                        if os.environ.get("PRISM_TEST_WORKSPACE"):
                            page.get_by_role("link",name="Release reviews",exact=True).click()
                        page.get_by_role("link",name=access["id"],exact=False).click()
                        text=page.locator("main").inner_text()
                        for item in [access["id"],expected["heads"][1],"component tests","ben","2/2","PASS"]:
                            assert item in text,item
                        resp=context.request.get(url+"/r/"+access["id"]+"/export")
                        assert resp.ok and resp.json()["revision"]==expected["heads"][1]
                        transfer=context.request.get(url+"/r/"+shared+"/export")
                        assert transfer.ok and transfer.body()==raw.encode()
                        page.screenshot(path=str(out/f"{stage}-{actor}.png"),full_page=True)
                        context.close()
                    team_db = work/"server/team.db"
                    provider_db = str(team_db)+".provider"
                    if stage == "initial":
                        head, gate = new_head(work,product,env,url)
                        report = url+"/r/"+gate
                        before = rows(provider_db,"SELECT * FROM writes ORDER BY id")
                        sessions = {actor:workspace.session(browser,url,actor,access["tokens"][actor],
                                                              viewport={"width":1280,"height":960}) for actor in ("alice","ben")}
                        page = sessions["alice"].new_page()
                        page.goto(report)
                        page.get_by_label("PR number").fill("17")
                        text = click(page,report,"Refresh PR")
                        assert f"Head {head}" in text, "Refresh PR did not show the new head"
                        text = click(page,report,"Publish this report for this head")
                        check, = rows(team_db,"SELECT * FROM checks WHERE report=?",gate)
                        assert (check["state"],check["sha"],check["pr"]) == ("published",head,17) and check["provider_id"], check
                        assert f"published · check {check['provider_id']}" in text
                        page.screenshot(path=str(out/"initial-alice-published.png"),full_page=True)
                        page = sessions["ben"].new_page()
                        page.goto(report)
                        label = page.get_by_role("button",name=re.compile(r"^Rerun failed jobs for run \d+, attempt 1$")).inner_text()
                        run = int(re.search(r"run (\d+)",label)[1])
                        text = click(page,report,label)
                        audit, = rows(team_db,"SELECT * FROM reruns WHERE report=?",gate)
                        assert (audit["actor"],audit["state"],audit["sha"],audit["run"],audit["attempt"],audit["receipt"]) == \
                            ("ben","accepted",head,run,1,f"{run}/2"), audit
                        assert f"provider execution {run}/2" in text and "Rerun failed jobs" not in text
                        page.screenshot(path=str(out/"initial-ben-rerun.png"),full_page=True)
                        for session in sessions.values():
                            session.close()
                        added = rows(provider_db,"SELECT * FROM writes ORDER BY id")[len(before):]
                        assert [w["verb"] for w in added] == ["check","rerun"], added
                        assert all(json.loads(w["target"])["head_sha"] == head for w in added)
                        assert json.loads(added[1]["target"])["run"] == run
                        actions = dict(report=gate,head=head,check=check["provider_id"],run=run,receipt=audit["receipt"],
                                       provider_writes=[dict(verb=w["verb"],target=json.loads(w["target"]),
                                                             response=json.loads(w["response"])) for w in added])
                        (out/"actions.json").write_text(json.dumps(actions,indent=2))
                    else:
                        actions = json.loads((out/"actions.json").read_text())
                        report = url+"/r/"+actions["report"]
                        for actor in ("alice","ben"):
                            session = workspace.session(browser,url,actor,access["tokens"][actor],
                                                          viewport={"width":1280,"height":960})
                            page = session.new_page()
                            page.goto(report)
                            text = page.locator("main").inner_text()
                            assert f"published · check {actions['check']}" in text
                            assert f"provider execution {actions['receipt']}" in text and "Rerun failed jobs" not in text
                            page.screenshot(path=str(out/f"restarted-{actor}-actions.png"),full_page=True)
                            session.close()
                        assert len(rows(team_db,"SELECT * FROM reruns WHERE report=?",actions["report"])) == 1
                    browser.close()
                print(stage,"PASS",access["id"])
            finally:
                server.terminate()
                server.wait(timeout=10)
                workspace.scrub(Path(log.name))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for arg in ("work","product","out"):
        parser.add_argument(arg,type=Path)
    args=parser.parse_args()
    main(args.work.resolve(),args.product.resolve(),args.out.resolve())
