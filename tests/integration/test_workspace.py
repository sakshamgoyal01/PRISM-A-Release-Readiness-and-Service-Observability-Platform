"""Exercise the workspace entry point with genuine scanner and SQLite stores."""
import io
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from prism import service
from prism.team.store import Team
from prism.ui.workspace import Workspace


class Browser:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, "", ""

    def visit(self, path, data=None, *, origin=None, upload=None):
        raw = urlencode(dict(csrf=self.csrf, **data), doseq=True).encode() if data is not None else b""
        url, _, query = path.split("#",1)[0].partition("?")
        env = {"REQUEST_METHOD":"POST" if data is not None else "GET","PATH_INFO":url,"HTTP_HOST":"127.0.0.1:8541",
               "QUERY_STRING":query,"wsgi.input":io.BytesIO(raw),"CONTENT_LENGTH":str(len(raw)),"HTTP_COOKIE":self.cookie}
        if upload is not None:
            from urllib3.filepost import encode_multipart_formdata
            raw, content_type = encode_multipart_formdata([("csrf", self.csrf), ("checks", "gha.permissions"), *upload])
            env.update(REQUEST_METHOD="POST", CONTENT_TYPE=content_type, CONTENT_LENGTH=str(len(raw)))
            env["wsgi.input"] = io.BytesIO(raw)
        if origin: env["HTTP_ORIGIN"] = origin
        def start(status, headers):
            self.status = int(status[:3])
            self.headers = dict(headers)
            self.cookie = self.headers["Set-Cookie"].split(";")[0]
        body = b"".join(self.app(env,start)).decode()
        match = re.search('name="csrf" value="([^"]+)"',body)
        if match: self.csrf = match[1]
        if self.status==303: return self.visit(self.headers["Location"])
        return body


class WorkspaceFlow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        home = patch.dict(os.environ, PRISM_HOME=str(self.root/"home"))
        home.start()
        self.addCleanup(home.stop)
        self.team = Team(self.root/"team.db")
        self.app = Workspace(self.team,"http://127.0.0.1:8541")
        self.local = Browser(self.app)
        self.guest = Browser(self.app)

    def test_signin_form_preserves_origin_and_requires_current_csrf(self):
        token = self.team.person("ben")
        self.guest.visit("/signin")
        self.assertEqual(self.guest.headers["Referrer-Policy"], "same-origin")
        for origin in ("null", "https://other.invalid"):
            with self.subTest(origin=origin):
                self.guest.visit("/signin", {"token": token}, origin=origin)
                self.assertEqual(self.guest.status, 401)
        self.guest.csrf = "wrong-token"
        self.guest.visit("/signin", {"token": token}, origin=self.app.url)
        self.assertEqual(self.guest.status, 401)
        self.guest.visit("/signin")
        result = self.guest.visit("/signin", {"token": token}, origin=self.app.url)
        self.assertEqual(self.guest.status, 200)
        self.assertIn("ben · no project grant", result)

    def test_first_use_and_existing_store(self):
        self.assertIn("Continue to scan",self.local.visit("/_open?key="+self.app.launch_key))
        repo = self.root/"sample"
        repo.mkdir()
        self.local.visit("/scans")
        result = self.local.visit("/scans",{"source":repo,"checks":["gha.permissions"]})
        rid = service.list_runs()[0]["run_id"]
        self.assertIn(rid,result)
        self.assertIn(rid,self.local.visit("/"))
        for path in ("/services","/recovery"):
            self.assertIn("prism-team grant",self.local.visit(path))
        self.assertNotIn(rid,self.guest.visit("/"))
        self.guest.visit("/scans/"+rid)
        self.assertIn(self.guest.status,(401,403))
        token = self.team.person("ben")
        self.team.project("release","orders","example/orders")
        self.team.grant("release","orders","ben","reviewer")
        restarted = Browser(Workspace(Team(self.team.path),self.app.url))
        restarted.visit("/signin")
        self.assertIn("ben · release / orders · reviewer",restarted.visit("/signin",{"token":token}))
        self.assertIn("project owner",restarted.visit("/services"))
        self.assertIn("project owner",restarted.visit("/recovery"))
        self.assertNotIn(rid,restarted.visit("/"))

    def test_compact_findings_keep_all_filtered_export_rows(self):
        import json
        self.local.visit("/_open?key="+self.app.launch_key)
        repo = self.root/"many"
        workflows = repo/".github/workflows"
        workflows.mkdir(parents=True)
        for index in range(12):
            (workflows/f"job{index}.yml").write_text("on: push\npermissions: write-all\njobs:\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
        report = service.scan(repo, checks=["gha.permissions"])
        path = "/scans/"+report["run_id"]
        first = self.local.visit(path+"?priority=high")
        self.assertEqual(first.count('#issue-detail"'), 10)
        self.assertEqual(first.count('aria-label="Selected finding"'), 1)
        other = self.local.visit(path+"?item=2")
        self.assertIn('<small>#2 ·', other)
        self.assertIn("Page 1 of 2", first)
        self.assertIn("priority=high&amp;page=2", first)
        last = self.local.visit(path+"?priority=high&page=2")
        self.assertEqual(last.count('#issue-detail"'), 2)
        self.assertEqual(len(json.loads(self.local.visit(path+"/findings.json?priority=high&page=2"))), 12)

    def test_consent_private_export_role_and_revocation(self):
        self.local.visit("/_open?key="+self.app.launch_key)
        repo = self.root/"private-fixture"
        (repo/".github/workflows").mkdir(parents=True)
        (repo/".github/workflows/build.yml").write_text("on: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
        r=service.scan(repo,checks=["gha.permissions"])
        path="/scans/"+r["run_id"]
        for actor in ("alice","ben","eve"):
            setattr(self,actor,self.team.person(actor))
        self.team.project("release","orders","example/orders")
        self.team.project("other","orders","example/control")
        for actor in ("alice","ben","eve"):
            self.team.grant("other" if actor=="eve" else "release","orders",actor,"owner" if actor=="alice" else "reviewer")
        self.team.map("release","orders","alice",r["project"]["id"])
        self.local.visit("/signin")
        self.local.visit("/signin",{"token":self.alice})
        self.local.visit(path)
        self.local.visit(path,{"verb":"triage","key":r["review_items"][0]["key"],"status":"accepted risk","note":"PRIVATE-NOTE"})
        self.assertIn("PRIVATE-NOTE",self.local.visit(path+"/findings.csv"))
        self.local.visit(path)
        preview=self.local.visit(path,{"verb":"share-preview"})
        self.assertNotIn("PRIVATE-NOTE",preview)
        self.local.visit(path,{"verb":"cancel"})
        self.assertEqual(self.team.list(self.alice),[])
        preview=self.local.visit(path,{"verb":"share-preview"})
        nonce=re.search('name="nonce" value="([^"]+)"',preview)[1]
        self.local.visit(path,{"verb":"upload","nonce":nonce},origin="http://other.invalid")
        self.assertFalse(self.team.list(self.alice))
        self.local.visit(path,{"verb":"upload","nonce":nonce})
        row,=self.team.list(self.alice)
        target="/r/"+row["id"]
        self.guest.visit("/signin")
        self.guest.visit("/signin",{"token":self.ben})
        self.assertIn(r["run_id"],self.guest.visit(target))
        self.assertNotIn("PRIVATE-NOTE",self.guest.visit(target+"/export"))
        self.guest.visit(path)
        self.assertEqual(self.guest.status,403)
        self.team.grant("release","orders","ben","revoked")
        self.guest.visit(target+"/export")
        self.assertEqual(self.guest.status,403)
        self.guest.visit("/signin")
        self.guest.visit("/signin",{"token":self.eve})
        self.assertNotIn(row["id"],self.guest.visit("/reviews"))
        self.guest.visit(target)
        self.assertEqual(self.guest.status,403)

    def test_picker_verification_and_advice_consent(self):
        from zipfile import ZipFile
        from prism.advice import providers
        self.local.visit("/_open?key="+self.app.launch_key)
        repo=self.root/"tree"
        workflow=repo/".github/workflows/build.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text("on: push\npermissions: write-all\njobs:\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
        archive=self.root/"snapshot.zip"
        with ZipFile(archive,"w") as z:
            z.write(workflow,"tree/.github/workflows/build.yml")
        picker = self.local.visit("/scans")
        self.assertIn('type="file" name="folder" webkitdirectory', picker)
        self.assertIn('type="file" name="zip" accept=".zip"', picker)
        for upload in ([],[("zip",("invalid.zip",b"invalid"))]):
            self.local.visit("/scans",upload=upload)
            self.assertEqual(self.local.status,400)
            self.assertEqual(service.list_runs(),[])
        sent = [("zip", ("snapshot.zip", archive.read_bytes())),
                ("folder", ("tree/.github/workflows/build.yml", workflow.read_bytes()))]
        for upload in sent:
            page = self.local.visit("/scans", upload=[upload])
            self.assertIn("BLOCK", page)
            self.assertIn("build.yml:2", page)
            report = service.read(service.list_runs()[0]["run_id"])
            self.assertTrue(report["project"]["input"]["device_upload"])
            self.assertFalse(Path(report["project"]["root"]).exists())
        self.local.visit("/scans", upload=[("folder", ("../outside", b"x"))])
        self.assertEqual(self.local.status, 400)
        # A path-based baseline can reopen the live checkout for verification.
        self.local.visit("/scans", {"source": str(repo), "checks": ["gha.permissions"]})
        rid=service.list_runs()[0]["run_id"]
        path="/scans/"+rid
        self.assertIn(rid,self.local.visit("/?run="+rid))
        data=dict(provider="openai",model="test-model")
        with patch.object(providers,"recommend",return_value="Fixture recommendation") as provider:
            preview=self.local.visit(path,dict(data,verb="advice-preview"))
            self.assertIn("Advice preview",preview)
            nonce=re.search('name="nonce" value="([^"]+)"',preview)[1]
            self.local.visit(path,dict(data,verb="send",nonce=nonce,model="changed"))
            self.assertEqual(self.local.status,400)
            provider.assert_not_called()
            self.local.visit(path)
            preview=self.local.visit(path,dict(data,verb="advice-preview"))
            nonce=re.search('name="nonce" value="([^"]+)"',preview)[1]
            self.assertIn("Fixture recommendation",self.local.visit(path,dict(data,verb="send",nonce=nonce)))
            provider.assert_called_once()
        workflow.write_text(workflow.read_text().replace("write-all","read-all"))
        self.local.visit(path)
        self.assertIn("Resolved",self.local.visit(path,{"verb":"rerun"}))
        current=service.read(service.list_runs()[0]["run_id"])
        self.assertEqual(current["baseline_run_id"],rid)
        self.assertEqual(current["comparison"]["summary"]["resolved"],1)
