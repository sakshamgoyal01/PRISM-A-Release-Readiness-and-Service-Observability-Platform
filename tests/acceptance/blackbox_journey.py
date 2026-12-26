"""Real Chrome, team HTTP upload and local Docker pass/fail/retest from the current checkout."""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile

from playwright.sync_api import sync_playwright
from phase5_browser import listener
from workspace_browser import private_link
from prism import service
from prism.team.store import Team


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])


def main(work):
    repo = work/"orders"
    wf = repo/".github/workflows/build.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text("name: Local test\non: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-24.04\n"
                  "    steps:\n      - uses: actions/checkout@v4\n      - name: Unit test\n        run: |\n          if test -f ready.txt; then echo PASS; else echo FAIL; exit 1; fi\n")
    home = work/"home"
    os.environ["PRISM_HOME"] = str(home)
    team = Team(work/"team.db")
    team.project("demo","orders","demo/orders")
    token = team.person("alice")
    team.grant("demo","orders","alice","owner")
    reviewer_token=team.person("ben")
    team.grant("demo","orders","ben","reviewer")
    uiport, remoteport = port(), port()
    while remoteport == uiport:
        remoteport = port()
    ui, remote = "http://127.0.0.1:"+uiport, "http://127.0.0.1:"+remoteport
    bindir = Path(sys.executable).parent
    with listener([bindir/"prism-team","--db",team.path,"serve","--origin",remote,"--port",remoteport],
                  remote,os.environ,work/"team.log"), listener(
                  [bindir/"prism","ui","--db",work/"local.db","--no-browser","--port",uiport],
                  ui+"/_stcore/health",os.environ,work/"ui.log"), sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        page = browser.new_page()
        page.goto(private_link(work/"ui.log"))
        page.get_by_label("Share with a hosted PRISM team").check()
        for name,value in (("origin",remote),("workspace","demo"),("project","orders"),("repository","demo/orders")):
            page.locator(f'[name="{name}"]').fill(value)
        page.get_by_role("button",name="Continue to scan").click()
        page.get_by_text("Checks to run",exact=True).click()
        for check in page.locator('[name="checks"]').all():
            check.set_checked(check.input_value()=="gha.permissions")
        page.get_by_label("Local folder, ZIP or file path").fill(str(repo))
        page.get_by_role("button",name="Run scan").click()
        page.get_by_role("heading",name="BLOCK",exact=True).wait_for()
        rid = page.url.split("/")[-1]
        team.map("demo","orders","alice",service.read(rid)["project"]["id"])
        assert "Suggested fix" in page.locator("#issue-detail").inner_text()
        page.get_by_role("button",name="Preview cloud upload").click()
        preview = json.loads(page.locator("pre").inner_text())
        assert preview["source_run"]==rid and not team.list(token)
        page.get_by_label("Team uploader token").fill(token)
        page.get_by_role("button",name="Approve cloud upload").click()
        page.get_by_role("link",name="Open the team review").wait_for()
        assert json.loads(team.read(token,team.list(token)[0]["id"])["body"])==preview
        page.goto(ui+"/scans/"+rid)
        page.get_by_label("Assignee (project member, optional)").fill("ben")
        page.get_by_role("button",name="Preview finding handoff to hosted team").click()
        handoff=json.loads(page.locator("pre").inner_text())["handoff"]
        assert handoff["owner"]=="ben" and handoff["file"]==".github/workflows/build.yml"
        page.get_by_label("Team uploader token").fill(token)
        page.get_by_role("button",name="Approve cloud upload").click()
        review_url=page.get_by_role("link",name="Open the team review").get_attribute("href")
        reviewer=browser.new_context(http_credentials=dict(username="ben",password=reviewer_token))
        detail=reviewer.new_page()
        detail.goto(review_url)
        assert handoff["correction"] in detail.locator("main").inner_text()
        reviewer.close()
        page.goto(ui+"/scans/"+rid)
        page.get_by_role("link",name="Check CI/CD and run a local trial").click()
        carried_path = page.get_by_label("Local folder, ZIP or file path").input_value()
        assert carried_path and Path(carried_path).samefile(repo), (carried_path, str(repo))
        page.get_by_text("Checks to run",exact=True).click()
        for check in page.locator('fieldset [name="checks"]').all():
            check.uncheck()
        page.get_by_label("Run supported Bash jobs in local Docker").check()
        page.get_by_role("button",name="Run scan").click(timeout=180000)
        page.wait_for_url(ui + "/scans/*", timeout=180000)
        trial_section = page.locator("section").filter(
            has=page.get_by_role("heading", name="CI/CD verification", exact=True)
        )
        trial_section.wait_for()
        evidence = trial_section.inner_text()
        assert trial_section.get_by_text("FAIL", exact=True).is_visible(), evidence
        assert ".github/workflows/build.yml#build" in evidence and "step 2 · exit 1" in evidence, evidence
        trial_section.get_by_text("Runner output",exact=True).click()
        assert "Output: FAIL" in trial_section.inner_text()
        (repo/"ready.txt").touch()
        page.get_by_role("button",name="Rerun local jobs and verify against this scan").click(timeout=180000)
        page.get_by_role("heading",name="PASS",exact=True).wait_for()
        assert "Resolved · 1" in page.locator("main").inner_text()
        browser.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="prism-blackbox-host-") as tmp:
        main(Path(tmp))
    print("PASS Chrome onboarding, exact team upload, Docker step failure and verified correction")
