"""Product review regressions through the authenticated workspace routes."""
import io
import json
import os
import re
import shlex
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from prism import service
from prism.cli.main import _print_report
from prism.team.store import Team
from prism.ui.workspace import Workspace
from tests.integration.test_workspace import Browser


class PilotJourney(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        settings=patch.dict(os.environ,PRISM_HOME=str(self.root/"private runs"))
        settings.start()
        self.addCleanup(settings.stop)
        self.team=Team(self.root/"team.db")
        self.site=Workspace(self.team,"http://127.0.0.1:8541")
        self.tokens={name:self.team.person(name) for name in ("alice","ben","eve")}
        self.team.project("pilot","orders","example/orders")
        self.team.project("other","orders","other/orders")
        for name in self.tokens:
            self.team.grant("other" if name=="eve" else "pilot","orders",name,"owner" if name=="alice" else "reviewer")
        self.op=Browser(self.site)
        self.op.visit("/_open?key="+self.site.launch_key)
        self.repo=self.root/"source"
        self.file=self.repo/".github/workflows/build.yml"
        self.file.parent.mkdir(parents=True)
        self.file.write_text("on: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")

    def sign(self,browser,actor):
        browser.visit("/signin")
        browser.visit("/signin",{"token":self.tokens[actor]},origin=self.site.url)
        self.assertEqual(browser.status,200)

    def scan(self):
        report=service.scan(self.repo,checks=["gha.permissions"])
        return report,"/scans/"+report["run_id"]

    def test_store_command_and_setup_rotation(self):
        r,path=self.scan()
        for store in ("private runs","second store"):
            with patch.dict(os.environ,PRISM_HOME=str(self.root/store)):
                r,path=self.scan()
                buf=io.StringIO()
                with redirect_stdout(buf): _print_report(r)
                cmd=shlex.split(buf.getvalue().split("Open saved run: ")[1])
                self.assertEqual(cmd,["PRISM_HOME="+str((self.root/store).resolve()),"prism","ui","--run",r["run_id"],"--port","0"])
        self.op.visit("/blackbox/setup",dict(mode="team",provider="openai",model="example-model",key="PRIVATE-SESSION",
                         origin="https://example.invalid",workspace="pilot",project="orders",repository="example/orders"))
        for actor in ("alice","ben"):
            self.sign(self.op,actor)
            page=self.op.visit("/scans")
            self.assertIn("https://example.invalid",page)
            self.assertIn("example-model",page)
            self.assertNotIn("PRIVATE-SESSION",repr(self.site.sessions))
            self.op.visit("/signin")
            self.op.visit("/signin",dict(verb="logout"))
            self.assertIn("example-model",self.op.visit("/scans"))

    def test_opt_in_handoff_and_selected_fix(self):
        r,path=self.scan()
        key=r["review_items"][0]["key"]
        self.sign(self.op,"alice")
        self.op.visit(path)
        self.op.visit(path,dict(verb="triage",key=key,status="open",note="DO-NOT-SHARE"))
        self.team.map("pilot","orders","alice",r["project"]["id"])
        self.op.visit(path)
        def preview(fields):
            page=self.op.visit(path,dict(fields,verb="share-preview"))
            self.assertEqual(self.op.status,200)
            self.assertNotIn("DO-NOT-SHARE",page)
            return re.search('name="nonce" value="([^"]+)"',page)[1]
        summary=preview({})
        self.op.visit(path,dict(verb="upload",nonce=summary))
        shared=self.team.list(self.tokens["alice"])[0]["id"]
        reviewer=Browser(self.site)
        self.sign(reviewer,"ben")
        self.assertNotIn("build.yml",reviewer.visit("/r/"+shared))
        fields=dict(finding=key,owner="ben")
        self.op.visit(path)
        nonce=preview(fields)
        self.op.visit(path,dict(fields,verb="upload",nonce=nonce,owner="alice"))
        self.assertEqual(self.op.status,400)
        nonce=preview(fields)
        self.op.visit(path,dict(fields,verb="upload",nonce=nonce))
        page=reviewer.visit("/r/"+shared)
        for value in ("Finding handoff","build.yml","contents: read","ben"):
            self.assertIn(value,page)
        self.assertNotIn(str(self.repo),page)
        self.assertNotIn("DO-NOT-SHARE",page)
        foreign=Browser(self.site)
        self.sign(foreign,"eve")
        foreign.visit("/r/"+shared)
        self.assertEqual(foreign.status,403)
        self.file.write_text(self.file.read_text().replace("write-all","read-all"))
        self.op.visit(path)
        result=self.op.visit(path,dict(verb="rerun",verify=key))
        self.assertIn("Selected fix: resolved",result)

    def test_large_filtered_page_and_occurrences(self):
        report,path=self.scan()
        prototype=dict(report["review_items"][0],image="sample:v1",check="containers.images",
                       checks=["containers.images"],package="widget",installed="1.0",priority="high")
        entries=[]
        for i in range(2028):
            entries.append(dict(prototype,key=f"{i:032x}",
                                rule=f"ADV-{i//2}",package_target=f"package/path-{i}"))
        data=dict(report,review_items=entries,findings=entries)
        with patch.object(service,"read",return_value=data):
            view="image=sample%3Av1&page=2&item=52&priority=high"
            page=self.op.visit(path+"?"+view)
            self.assertIn("<small>#52 ·",page)
            self.assertIn("package/path-51",page)
            rendered=self.op.visit(path,dict(verb="triage",key=entries[51]["key"],view=view,status="accepted risk",note="retain"))
            for expected in ("Page 2 of 41","<small>#52 ·","accepted risk","2 occurrence(s)"):
                self.assertIn(expected,rendered)
            self.assertEqual(len(json.loads(self.op.visit(path+"/findings.json?"+view))),2028)

    @patch.dict(os.environ, PRISM_TRIVY_CACHE="")
    def test_readiness_and_progress_are_private(self):
        with patch("prism.scan.tools.which",return_value=None), patch("prism.ui.readiness.shutil.which",return_value=None):
            self.op.visit("/scans")
            state=json.loads(self.op.visit("/scans/readiness",dict(checks=["pipelines.taudit","code.dependencies","pipelines.trial"])))
        self.assertIn("not installed",state["pipelines.taudit"])
        self.assertIn("database missing",state["code.dependencies"])
        self.assertIn("unavailable",state["pipelines.trial"])
        original=service.scan
        progress=[]
        def run(*args,**kwargs):
            update=kwargs["progress"]
            def record(check):
                update(check)
                progress.append(json.loads(self.op.visit("/scans/progress?id=t1")))
            return original(*args,**dict(kwargs,progress=record))
        self.op.visit("/scans")
        with patch.object(service,"scan",side_effect=run):
            self.op.visit("/scans",dict(source=str(self.repo),checks=["gha.permissions"],scan_request="t1"))
        self.assertEqual(progress,["Running gha.permissions"])
        guest=Browser(self.site)
        guest.visit("/scans/progress?id=t1")
        self.assertEqual(guest.status,401)

    def test_owner_registers_and_reviewer_approves_recovery(self):
        self.sign(self.op,"alice")
        fixture=Path(__file__).resolve().parents[2]/"fixtures/phase8"
        self.op.visit("/recovery/register")
        self.op.visit("/recovery/register",dict(scope="pilot/orders",plan=(fixture/"plan.json").read_text(),
                      dataset=(fixture/"data.json").read_text()))
        pid=self.site.recovery.list_plans(self.tokens["alice"])[0]["id"]
        target="/recovery/plans/"+pid
        ben=Browser(self.site)
        self.sign(ben,"ben")
        ben.visit("/recovery/register")
        self.assertEqual(ben.status,403)
        ben.visit(target)
        ben.visit(target,dict(verb="approve"))
        page=self.op.visit(target)
        self.assertIn('type="datetime-local"',page)
        self.assertIn('<select name="incident">',page)
        result=self.op.visit(target,dict(verb="run",type="drill",backup="A",interrupted="2027-01-02T10:00",
                                        available="2027-01-02T10:47"))
        self.assertIn("RPO MISS",result)

    def test_owner_manages_audience_and_revocation(self):
        self.sign(self.op,"alice")
        reviewer=Browser(self.site)
        self.sign(reviewer,"ben")
        self.op.visit("/members")
        self.op.visit("/members",dict(scope="pilot/orders",actor="ben",role="revoked"))
        self.assertEqual(self.op.status,200)
        reviewer.visit("/members")
        self.assertEqual(reviewer.status,403)
        self.op.visit("/members",dict(scope="pilot/orders",actor="ben",role="reviewer"))
        self.assertIn("ben · reviewer",reviewer.visit("/members"))
        reviewer.visit("/members",dict(scope="pilot/orders",actor="ben",role="owner"))
        self.assertEqual(reviewer.status,403)
