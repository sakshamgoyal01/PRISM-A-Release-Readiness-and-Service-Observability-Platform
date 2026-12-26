import unittest
from datetime import timedelta
from prism.team import monitoring,sre


class OperationalEvidence(unittest.TestCase):
    now=monitoring.utc("2027-01-02T02:15:00Z")
    scope=dict(service="checkout",environment="production",digest="sha256:"+"a"*64)

    def setUp(self):
        self.spec=dict(kind="backup",id="job",resource="orders",owner="team",origin="http://localhost",
                       deadline="02:00",max_output_minutes=60)
        self.response=dict(scope=dict(self.scope,resource="orders"),kind="backup",complete=True,
                           start="2027-01-02T00:00:00Z",end=self.now.isoformat(),observed_at=self.now.isoformat(),
                           expected_run="2027-01-02",completed=None,output=None)

    def observe(self,**changes):
        return sre.observe(self.spec,self.scope,self.now,lambda *_:dict(self.response,**changes))

    def test_complete_history_only(self):
        self.assertEqual(self.observe()["reason"],"Missed deadline")
        for edits in (dict(complete=False),dict(start="2027-01-02T01:00:00Z"),dict(end="2027-01-02T01:59:00Z")):
            self.assertEqual(self.observe(**edits)["state"],"unknown")

    def test_timestamp_scope_and_age(self):
        for edits in (dict(scope=dict(self.scope,resource="ledger")),dict(expected_run="2027-01-01"),
                      dict(observed_at="2027-01-02T02:16:00Z"),dict(completed="2027-01-02T02:16:00Z")):
            with self.assertRaises(ValueError):
                self.observe(**edits)
        self.assertEqual(self.observe(completed="2027-01-02T02:10:00Z")["state"],"unknown")
        for minutes,state in ((60,"healthy"),(61,"actionable")):
            r=self.observe(completed="2027-01-02T02:10:00Z",output=(self.now-timedelta(minutes=minutes)).isoformat())
            self.assertEqual(r["state"],state)

    def test_daily_boundary(self):
        just_before=monitoring.utc("2027-01-02T01:59:59Z")
        self.assertEqual(sre.window(self.spec,just_before)[2].day,1)
        self.assertEqual(sre.window(self.spec,just_before+timedelta(seconds=1))[2].day,2)

    def test_signal_configuration(self):
        for key,value in (("deadline","25:00"),("max_output_minutes",True),("owner","?")):
            with self.assertRaises(ValueError):
                monitoring.configure(dict(self.spec,**{key:value}))
