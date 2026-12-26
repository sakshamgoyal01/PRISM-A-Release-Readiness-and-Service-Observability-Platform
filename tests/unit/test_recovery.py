import copy
import json
from pathlib import Path
import unittest

from prism.team.recovery.orders import restore,validate_dataset

FIX=Path(__file__).resolve().parents[2]/"fixtures/phase8"
STOP="2027-01-02T10:00:00Z"
UP="2027-01-02T10:47:00Z"


class RecoveryEvidence(unittest.TestCase):
    def setUp(self):
        self.plan=json.loads((FIX/"plan.json").read_bytes())
        self.data=json.loads((FIX/"data.json").read_bytes())
        validate_dataset(self.data)

    def run_case(self,available=UP,validate=True):
        return restore(self.data,"A",self.plan,STOP,available,validate)

    def test_independent_objectives(self):
        r=self.run_case()
        self.assertEqual((r["rto"]["outcome"],r["rpo"]["outcome"]),("PASS","MISS"))
        self.assertEqual((r["rto"]["observed_minutes"],r["rpo"]["observed_minutes"]),(47,18))
        self.assertEqual(r["execution"]["responses"][-1]["response"]["id"],"order-3")
        for stamp in ("2027-01-02T09:59:00Z",None):
            r=self.run_case(stamp)
            self.assertEqual(r["rto"]["outcome"],"UNVERIFIED")
            self.assertEqual(r["rpo"]["observed_minutes"],18)
            self.assertTrue(r["execution"]["gaps"])

    def test_requires_application_and_intact_prefix(self):
        r=self.run_case(validate=False)
        self.assertEqual(r["execution"]["responses"],[])
        self.assertEqual(r["rpo"]["outcome"],r["rto"]["outcome"])
        self.assertEqual(r["rto"]["outcome"],"UNVERIFIED")
        original=copy.deepcopy(self.data)
        for edit in ("missing","altered","duplicate"):
            self.data=copy.deepcopy(original)
            rows=self.data["backups"]["A"]["records"]
            if edit=="missing":
                del rows[0]
            elif edit=="altered":
                rows[-1]["amount"]+=1
            else:
                rows.append(rows[0])
            r=self.run_case()
            self.assertEqual(r["rpo"]["outcome"],"UNVERIFIED")
            self.assertTrue(r["execution"]["gaps"])

    def test_unordered_timeline_and_exact_limits(self):
        r=restore(self.data,"B",self.plan,"2027-01-02T09:50:00Z",UP,True)
        self.assertEqual(r["rpo"]["outcome"],"UNVERIFIED")
        with self.assertRaises(ValueError):
            self.run_case("2027-01-02T10:47")
        self.plan.update(rto_minutes=47,rpo_minutes=18)
        r=self.run_case()
        self.assertEqual(r["rpo"]["outcome"],r["rto"]["outcome"])
        self.assertEqual(r["rto"]["outcome"],"PASS")

    def test_journal_order(self):
        self.data["journal"].reverse()
        with self.assertRaises(ValueError):
            validate_dataset(self.data)
