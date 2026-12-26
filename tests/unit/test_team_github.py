"""Offline GitHub installation contract. No credentials or provider traffic."""
import json
import os
import unittest
from io import BytesIO
from unittest.mock import patch

from prism.team.github import GitHub


class Installation(unittest.TestCase):
    def test_scope_and_check_payload(self):
        head="a"*40
        replies=[
            dict(total_count=1,repositories=[dict(full_name="org/release",id=14)]),
            dict(head_sha=head,id=7,app=dict(id=42)),
            {},
            dict(head_sha=head,run_attempt=2),
        ]
        calls=[]
        def respond(req, timeout):
            calls.append((req.full_url,req.get_method(),json.loads(req.data) if req.data else None))
            return BytesIO(json.dumps(replies.pop(0)).encode())
        with patch.dict(os.environ,{"PRISM_GITHUB_INSTALLATION_TOKEN":"fixture","PRISM_GITHUB_APP_ID":"42"}), \
             patch("prism.team.github.build_opener") as opener:
            opener.return_value.open.side_effect=respond
            provider=GitHub("org/release")
            self.assertEqual(provider.repository_id,14)
            receipt=provider.publish(17,head,"report-id","BLOCK","bounded summary")
            self.assertEqual(receipt["id"],"7")
            self.assertIsNone(provider.rerun(17,head,9,1,"intent"))
            self.assertTrue(provider.history("rerun","intent",head,9,1)["observed"])
        self.assertEqual(calls[1][2]["head_sha"],head)
        self.assertEqual(calls[1][2]["conclusion"],"failure")
        self.assertEqual(calls[2],("https://api.github.com/repos/org/release/actions/runs/9/rerun-failed-jobs","POST",{}))

    def test_multirepository_installation_rejected(self):
        with patch.dict(os.environ,{"PRISM_GITHUB_INSTALLATION_TOKEN":"fixture","PRISM_GITHUB_APP_ID":"42"}), \
             patch.object(GitHub,"api",return_value={"total_count":2}):
            with self.assertRaisesRegex(ValueError,"restricted"):
                GitHub("org/release")
