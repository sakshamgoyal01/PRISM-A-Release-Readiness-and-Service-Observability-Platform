import json
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from prism import service
from prism.infra import rds
from tests.helpers import REPO, isolated_home

FIX = REPO / "fixtures/phase5"
DB = "aws_db_instance.orders"


class InfraReview(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(isolated_home())
        self.plan = self.tmp/"plan.json"
        shutil.copy(FIX/"inputs/plan.json", self.plan)
        self.config = self.tmp/"inventory.json"

    def scan(self, source=None, config=None):
        return service.scan(source or self.plan, infrastructure=True, policy=FIX/"policy.json",
                            environment="production", inventory_config=config)

    def change(self, edit):
        plan = json.loads(self.plan.read_text())
        edit(plan["resource_changes"][0]["change"])
        self.plan.write_text(json.dumps(plan))

    def test_actions_and_empty_plan(self):
        for actions, action in ((["create","delete"],"replace"),(["delete","create"],"replace"),(["delete"],"delete"),
                                (["no-op"],"no-op"),(["update"],"update"),(["create"],"create")):
            self.change(lambda c: c.update(actions=actions))
            report = self.scan()
            item = report["infrastructure"][0]
            self.assertEqual(item["action"], action)
            self.assertTrue(item["unknown_values"])
            self.assertEqual(report["decision"], "BLOCK" if action in ("replace","delete") else "PASS")
        self.plan.write_text('{"format_version":"1.2","resource_changes":[]}')
        self.assertEqual(self.scan()["decision"], "PASS")

    def test_sensitive_before_attribute_and_root_mask(self):
        self.change(lambda c: c.update(before_sensitive={"allocated_storage": True}))
        report = self.scan(config=FIX/"inventory.json")
        d = report["infrastructure"][0]["drift"]
        self.assertEqual(d["state"], "unknown")
        self.assertNotIn("allocated_storage", d["observed"])
        self.change(lambda c: c.update(before_sensitive=True))
        with patch.object(rds,"fetch",side_effect=AssertionError("unexpected inventory call")):
            self.assertEqual(self.scan(config=FIX/"inventory.json")["infrastructure"][0]["expected"], {})

    def test_inventory_quality_and_wrong_scope(self):
        config = json.loads((FIX/"inventory.json").read_text())
        rows = config["response"]["DBInstances"]
        def state():
            self.config.write_text(json.dumps(config))
            report = self.scan(config=self.config)
            self.assertEqual(report["decision"], "BLOCK")
            return report["infrastructure"][0]["drift"]["state"]
        self.assertEqual(state(), "match")
        rows[0]["AllocatedStorage"] = 45
        self.assertEqual(state(), "different")
        config["response"]["complete"] = False
        self.assertEqual(state(), "unknown")
        config["response"]["complete"] = True
        rows[0]["DBInstanceArn"] = rows[0]["DBInstanceArn"].replace("orders","other")
        self.assertEqual(state(), "unknown")
        config["response"] = None
        self.assertEqual(state(), "unknown")
        self.assertEqual(self.scan(config=self.tmp/"missing")["coverage"]["state"], "partial")

    def test_aws_command_boundary(self):
        config = {"mode":"aws-rds","account":"123456789012","region":"us-east-1","resource":"orders","profile":"readonly"}
        self.config.write_text(json.dumps(config))
        response = json.loads((FIX/"inventory.json").read_text())["response"]
        with patch.object(subprocess,"run", return_value=subprocess.CompletedProcess([],0,json.dumps(response).encode())) as call:
            # Limit the patch to the adapter operation; no AWS executable or credentials used.
            result = self.scan(config=self.config)
        command = call.call_args.args[0]
        self.assertEqual(command[:5], ["aws","rds","describe-db-instances","--db-instance-identifier",
                                      response["DBInstances"][0]["DBInstanceArn"]])
        self.assertEqual(result["infrastructure"][0]["drift"]["state"], "match")

    def test_unsupported_and_sensitive_diagnostics(self):
        path = self.tmp/"odd.yaml"
        path.write_text("apiVersion: v1\nkind: Secret\nmetadata: {name: a}\n---\nx: [MALFORMED_PRIVATE_FIXTURE_577")
        report = self.scan(path)
        self.assertEqual(report["infrastructure"][0]["resource"], "v1/Secret/default/a")
        self.assertEqual(report["decision"], "INCOMPLETE")
        self.assertNotIn("MALFORMED_PRIVATE_FIXTURE_577", json.dumps(report))
        self.change(lambda c: c.update(actions=["PRIVATE-BAD-ACTION"]))
        report = self.scan()
        self.assertNotIn("PRIVATE-BAD-ACTION", json.dumps(report))
        self.assertEqual(report["decision"], "INCOMPLETE")

    def test_policy_contract_and_rerun(self):
        report = self.scan()
        self.assertEqual(service.rerun(report["run_id"])["infrastructure"], report["infrastructure"])
        doc = json.loads((FIX/"policy.json").read_text())
        del doc["environments"]["production"]["infrastructure"]["approvers"]["destructive"]
        with self.assertRaises(ValueError):
            service.scan(self.plan,policy=doc,environment="production")
