import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

import prism.ui
from prism import service
from prism.team import payload
from prism.team.client import upload
from prism.team.store import Team, Denied
from tests.helpers import isolated_home


class TeamReview(unittest.TestCase):
    def test_historical_preview_requires_explicit_run_mapping(self):
        with isolated_home() as root:
            rid="a"*32
            file=Path(os.environ["PRISM_HOME"])/"runs"/rid/"report.json"
            file.parent.mkdir(parents=True)
            private="fixture-private-path"
            file.write_text(json.dumps(dict(schema=1,id=rid,created="2026-12-24T00:00:00+00:00",decision="REVIEW",
                counts={},incomplete=[private],findings=[dict(rule="workflow.write-all",priority="review",
                file=private,line=2,evidence=private)])))
            original=file.read_bytes()
            raw=payload.preview(rid,"ws","project","example/repo")
            self.assertNotIn(private.encode(),raw)
            self.assertIsNone(json.loads(raw)["tree_proof"])
            team=Team(root/"team.sqlite")
            token=team.person("uploader")
            team.project("ws","project","example/repo")
            team.grant("ws","project","uploader","uploader")
            with self.assertRaises(Denied):
                team.upload(token,raw)
            team.map("ws","project","uploader","run-"+rid)
            self.assertEqual(team.read(token,team.upload(token,raw))["body"],raw)
            self.assertEqual(file.read_bytes(),original)

    def test_forms_keep_origin_while_origin_check_still_applies(self):
        import base64, hashlib, hmac
        from wsgiref.util import setup_testing_defaults
        from prism.team.web import Site
        with isolated_home() as root:
            rid="b"*32
            file=Path(os.environ["PRISM_HOME"])/"runs"/rid/"report.json"
            file.parent.mkdir(parents=True)
            file.write_text(json.dumps(dict(schema=1,id=rid,created="2026-12-24T00:00:00+00:00",decision="PASS",
                                            counts={},incomplete=[],findings=[])))
            raw=payload.preview(rid,"ws","project","example/repo")
            team=Team(root/"team.sqlite")
            token=team.person("alice")
            team.project("ws","project","example/repo")
            team.grant("ws","project","alice","owner")
            team.map("ws","project","alice","run-"+rid)
            shared=team.upload(token,raw)
            url="http://127.0.0.1:8610"
            site=Site(team,url)
            def call(path,body=None,origin=None):
                env={}
                setup_testing_defaults(env)
                env.update(PATH_INFO=path,REQUEST_METHOD="POST" if body is not None else "GET",
                           HTTP_AUTHORIZATION="Basic "+base64.b64encode(b"alice:"+token.encode()).decode(),
                           CONTENT_LENGTH=str(len(body or b"")),CONTENT_TYPE="application/x-www-form-urlencoded")
                if origin is not None:
                    env["HTTP_ORIGIN"]=origin
                env["wsgi.input"]=io.BytesIO(body or b"")
                seen=[]
                b"".join(site(env,lambda status,headers:seen.append((int(status.split()[0]),dict(headers)))))
                return seen[0]
            status,headers=call("/r/"+shared)
            self.assertEqual((status,headers["Referrer-Policy"]),(200,"same-origin"))
            csrf=hmac.new(token.encode(),("action/"+shared).encode(),hashlib.sha256).hexdigest()
            form=("verb=unknown&csrf="+csrf).encode()
            for origin in ("null","http://attacker.example"):
                self.assertEqual(call("/r/"+shared+"/action",form,origin)[0],403)
            self.assertEqual(call("/r/"+shared+"/action",b"verb=unknown&csrf=wrong",url)[0],403)
            self.assertEqual(call("/r/"+shared+"/action",form,url)[0],400)

    def test_streamlit_cancel_change_and_wire_bytes(self):
        with isolated_home() as root:
            repo=root/"private-local-name"
            repo.mkdir()
            r=service.scan(repo)
            rid=r["run_id"]
            team=Team(root/"team.sqlite")
            token=team.person("alice")
            team.project("ws","project","example/repo")
            team.grant("ws","project","alice","owner")
            team.map("ws","project","alice",r["project"]["id"])
            app=AppTest.from_file(str(Path(prism.ui.__file__).with_name("app.py")),default_timeout=30)
            app.query_params["run"]=rid
            app.run()
            def field(label):
                return next(x for x in app.text_input if x.label==label)
            def click(label):
                next(x for x in app.button if x.label==label).click().run()
                self.assertFalse(app.exception)
            for label,value in (("Destination workspace","ws"),("Team project","project"),
                                ("Mapped repository (owner/repository)","example/repo"),("Team access token",token)):
                field(label).input(value)
            app.run()
            with patch("prism.team.client.build_opener") as transport:
                click("Preview team report")
                click("Cancel sharing")
                self.assertEqual(team.list(token),[])
                click("Preview team report")
                field("Destination workspace").input("different").run()
                self.assertFalse(any(x.label=="Approve and upload" for x in app.button))
                field("Destination workspace").input("ws").run()
                click("Preview team report")
                transport.assert_not_called()
                raw=payload.preview(rid,"ws","project","example/repo")
                self.assertIn(raw.decode(),[x.value for x in app.code])
                def receive(req,timeout):
                    self.assertEqual(req.data,raw)
                    self.assertEqual(req.get_header("Authorization"),"Bearer "+token)
                    return io.BytesIO(json.dumps({"id":team.upload(token,req.data)}).encode())
                transport.return_value.open.side_effect=receive
                click("Approve and upload")
                self.assertEqual(len(team.list(token)),1)
                with self.assertRaises(ValueError):
                    upload("http://localhost:8610",token,raw,payload.approval("http://127.0.0.1:8610",raw))
                self.assertEqual(transport.call_count,1)
