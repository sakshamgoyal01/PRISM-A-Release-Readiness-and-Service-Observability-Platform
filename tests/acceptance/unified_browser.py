"""Installed single-origin vertical journey using real Chrome and an isolated store."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from zipfile import ZipFile

from phase5_browser import listener
from workspace_browser import private_link,session
from prism import service
from prism.team.store import Team


def run(work):
    work.mkdir(mode=0o700)
    os.environ["PRISM_HOME"]=str(work/"local")
    team=Team(work/"team.db")
    repo=work/"orders"
    wf=repo/".github/workflows"
    wf.mkdir(parents=True)
    (wf/"build.yml").write_text("on: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
    origin="http://127.0.0.1:18793"
    cmd=[Path(sys.executable).with_name("prism"),"ui","--port","18793","--no-browser","--db",team.path]
    log=work/"launcher.log"
    for stage in ("first","restart"):
        with listener(cmd,origin,os.environ,log):
            from playwright.sync_api import expect, sync_playwright
            with sync_playwright() as driver:
                browser=driver.chromium.launch(channel="chrome")
                op=browser.new_page(viewport={"width":int(os.getenv("PRISM_TEST_VIEWPORT","1280")),"height":900})
                op.goto(private_link(log))
                if stage=="first":
                    op.get_by_role("heading",name="Overview").wait_for()
                    op.keyboard.press("Tab")
                    assert op.locator(":focus-visible").count()==1
                    op.screenshot(path=str(work/"first-use.png"))
                    op.get_by_role("button",name="Continue to scan").click()
                    archive = work/"orders.zip"
                    with ZipFile(archive, "w") as zipped:
                        zipped.write(wf/"build.yml", ".github/workflows/build.yml")
                    with op.expect_file_chooser() as cancelled:
                        op.get_by_label("Choose ZIP", exact=True).click()
                    cancelled.value.set_files([])
                    assert service.list_runs()==[]
                    invalid=work/"invalid.zip"
                    invalid.write_bytes(b"unreadable fixture")
                    op.get_by_label("Choose ZIP",exact=True).set_input_files(invalid)
                    op.get_by_role("button",name="Run scan").click()
                    expect(op.locator("#working")).to_contain_text("ZIP archive", timeout=30_000)
                    assert service.list_runs()==[]
                    for label, device_file in (("Choose folder", repo), ("Choose ZIP", archive)):
                        op.get_by_text("Checks to run", exact=True).click()
                        for check in op.locator('[name="checks"]').all():
                            check.set_checked(check.input_value() == "gha.permissions")
                        op.get_by_label("Local folder, ZIP or file path").fill(str(work/"old-path"))
                        with op.expect_file_chooser() as chooser:
                            op.get_by_label(label, exact=True).click()
                        chooser.value.set_files(device_file)
                        assert op.get_by_label("Local folder, ZIP or file path").input_value() == ""
                        op.get_by_role("button", name="Run scan").click()
                        op.get_by_role("heading", name="BLOCK", exact=True).wait_for()
                        assert "build.yml:2" in op.locator("#issue-detail").inner_text()
                        op.get_by_role("link", name="Scans", exact=True).click()
                    op.get_by_text("Checks to run",exact=True).click()
                    for check in op.locator('[name="checks"]').all():
                        check.set_checked(check.input_value()=="gha.permissions")
                    op.get_by_label("Local folder, ZIP or file path").fill(str(repo))
                    op.get_by_role("button",name="Run scan").click()
                    op.get_by_role("heading",name="BLOCK",exact=True).wait_for()
                    rid=op.url.rsplit("/",1)[1]
                    report=service.read(rid)
                    assert report["created"] in op.locator("main").inner_text()
                    op.get_by_role("link",name="Overview",exact=True).click()
                    assert rid in op.locator("main").inner_text()
                    for dest in ("Services","Recovery"):
                        op.get_by_role("link",name=dest,exact=True).click()
                        assert "prism-team grant" in op.locator("main").inner_text()
                    team.project("release","orders","example/orders")
                    team.project("other","sample","example/sample")
                    tokens={k:team.person(k) for k in ("alice","ben","eve")}
                    for actor in tokens:
                        team.grant(*( ("other","sample") if actor=="eve" else ("release","orders")),actor,
                                   "owner" if actor=="alice" else "reviewer")
                    team.map("release","orders","alice",report["project"]["id"])
                    op.get_by_role("link",name="Team access").click()
                    op.get_by_label("Personal team token").fill(tokens["alice"])
                    op.get_by_role("button",name="Sign in",exact=True).click()
                    op.get_by_role("link",name=re.compile(rid)).click()
                    op.get_by_role("button",name="Preview shared report").click()
                    raw=op.locator("main pre").inner_text().encode()
                    op.get_by_role("button",name="Cancel").click()
                    assert not team.list(tokens["alice"])
                    op.get_by_role("button",name="Preview shared report").click()
                    op.get_by_role("button",name="Approve and share").click()
                    shared=op.url
                    assert team.read(tokens["ben"],shared.rsplit("/",1)[1])["body"]==raw
                widths = [int(os.environ["PRISM_TEST_VIEWPORT"])] if "PRISM_TEST_VIEWPORT" in os.environ else [1280,375]
                for width in widths:
                    ben=session(browser,origin,"ben",tokens["ben"],unified=True,viewport={"width":width,"height":850})
                    page=ben.new_page()
                    page.goto(origin)
                    for destination in ("Infrastructure", "Incidents", "Governance"):
                        nav = page.get_by_role("navigation", name="Workspace")
                        nav.get_by_role("link", name=destination, exact=True).click()
                        page.get_by_role("heading", name=destination, exact=True).wait_for()
                        nav.get_by_role("link", name="Overview", exact=True).click()
                        page.get_by_role("heading", name="Overview", exact=True).wait_for()
                    page.get_by_role("link",name="Release reviews",exact=True).click()
                    page.get_by_role("link",name=re.compile(shared.rsplit("/",1)[1])).click()
                    assert page.url==shared and rid in page.locator("main").inner_text()
                    assert report["decision"] in page.locator("main").inner_text()
                    assert ben.request.get(shared+"/export").body()==raw
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(work/f"{stage}-review-{width}.png"),full_page=True)
                    page.go_back()
                    page.reload()
                    page.get_by_role("heading",name="Release reviews").wait_for()
                    ben.close()
                eve=session(browser,origin,"eve",tokens["eve"],unified=True)
                assert eve.request.get(shared).status==403 and eve.request.get(shared+"/export").status==403
                assert rid not in eve.request.get(origin+"/scans/"+rid).text()
                eve.close()
                browser.close()
    print("PASS",json.dumps(dict(local=rid,shared=shared,decision=report["decision"],created=report["created"])))


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
