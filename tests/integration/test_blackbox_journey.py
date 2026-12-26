"""BLACKBOX onboarding, consent and evidence transitions in the actual workspace routes."""
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from prism import service
from prism.team import payload
from prism.team.store import Team
from prism.ui.workspace import Workspace
from tests.integration.test_workspace import Browser


class BlackboxJourney(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, PRISM_HOME=str(self.root/"private"), DOCKER_HOST="unix:///unused", DOCKER_CONTEXT="")
        env.start()
        self.addCleanup(env.stop)
        self.app = Workspace(Team(self.root/"local.db"), "http://127.0.0.1:8541")
        self.browser = Browser(self.app)
        self.browser.visit("/_open?key="+self.app.launch_key)
        self.repo = self.root/"repo"
        self.workflow = self.repo/".github/workflows/build.yml"
        self.workflow.parent.mkdir(parents=True)
        self.write("exit 7")

    def write(self, command):
        self.workflow.write_text("on: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-24.04\n"
                                 "    steps:\n      - name: Contract test\n        run: "+command+"\n")

    def test_onboarding_and_explicit_outbound_boundaries(self):
        local = self.browser
        self.assertIn("Set up BLACKBOX",local.visit("/"))
        self.assertIn("API key",local.visit("/blackbox/setup"))
        remote = Team(self.root/"remote.db")
        token = remote.person("alice")
        remote.project("acme","orders","example/orders")
        remote.grant("acme","orders","alice","owner")
        config = dict(mode="team", origin="https://team.example", workspace="acme", project="orders",
                      repository="example/orders",provider="openai",model="fixture",key="synthetic-test-key")
        self.assertIn("team.example",local.visit("/blackbox/setup",config))
        result = local.visit("/scans",dict(source=str(self.repo),checks=["gha.permissions"]))
        report = service.read(service.list_runs()[0]["run_id"])
        path = "/scans/"+report["run_id"]
        self.assertIn("Preview cloud upload",result)
        self.assertIn("Suggested fix",result)
        remote.map("acme","orders","alice",report["project"]["id"])
        def transport(origin, credential, raw, approval):
            self.assertEqual(approval,payload.approval(origin,raw))
            return remote.upload(credential,raw)
        with patch("prism.team.client.upload",side_effect=transport) as send:
            preview=local.visit(path,dict(verb="remote-preview"))
            nonce=re.search('name="nonce" value="([^"]+)"',preview)[1]
            send.assert_not_called()
            self.assertNotIn(config["key"],preview)
            local.visit(path,dict(verb="cancel"))
            self.assertFalse(remote.list(token))
            local.visit(path,{"verb":"remote-upload","nonce":nonce,"remote-token":token})
            self.assertEqual(local.status,400)
            preview=local.visit(path,dict(verb="remote-preview"))
            nonce=re.search('name="nonce" value="([^"]+)"',preview)[1]
            result=local.visit(path,{"verb":"remote-upload","nonce":nonce,"remote-token":token})
            self.assertIn(remote.list(token)[0]["id"],result)
            send.assert_called_once()
        local.visit(path)
        item=report["review_items"][0]["key"]
        advice=dict(provider="openai",model="fixture",finding=item)
        with patch("prism.advice.providers.recommend",return_value="fixture guidance") as provider:
            preview=local.visit(path,{**advice,"verb":"advice-preview"})
            provider.assert_not_called()
            nonce=re.search('name="nonce" value="([^"]+)"',preview)[1]
            local.visit(path,{**advice,"verb":"send","nonce":nonce})
            self.assertEqual(provider.call_args.kwargs["session_key"],config["key"])
        self.assertNotIn(config["key"],json.dumps(report))
        self.assertNotIn(config["key"],local.visit("/blackbox/setup"))
        guest=Browser(self.app)
        guest.visit("/blackbox/setup",config)
        self.assertEqual(guest.status,401)

    def test_local_trial_results_and_resolution(self):
        # Exercise the real shell and scanner with a stand-in for the container transport.
        from prism.scan.checks.trial import _docker as execute
        self.write("echo PRIVATE-LOG; echo FAIL; exit 7")
        def transport(argv, **kwargs):
            if "/bin/bash" in argv:
                return execute(argv[argv.index("/bin/bash"):], **kwargs)
            return 0
        with patch("prism.scan.checks.trial.shutil.which", return_value="/fixture/docker"), patch("prism.scan.checks.trial._docker", side_effect=transport):
            self.browser.visit("/scans?stage=ci")
            page=self.browser.visit("/scans?stage=ci",dict(source=str(self.repo),checks=["pipelines.trial"]))
            self.assertIn("FAIL",page)
            self.assertIn("step 1 · exit 7",page)
            self.assertIn("Output: FAIL",page)
            self.assertNotIn("PRIVATE-LOG",page)
            original=service.list_runs()[0]["run_id"]
            self.write("exit 0")
            fixed=service.rerun(original)
            self.assertEqual(fixed["decision"],"PASS")
            self.assertEqual(fixed["comparison"]["summary"]["resolved"],1)
            self.workflow.write_text(self.workflow.read_text().replace("Contract test","Different step"))
            self.assertEqual(service.rerun(original)["comparison"]["summary"]["unverified"],1)
            self.workflow.write_text(self.workflow.read_text().replace("run: exit 0","uses: actions/setup-node@v4"))
            incomplete=service.rerun(original)
            self.assertEqual(incomplete["decision"],"INCOMPLETE")
            self.assertEqual(incomplete["comparison"]["summary"]["unverified"],1)
