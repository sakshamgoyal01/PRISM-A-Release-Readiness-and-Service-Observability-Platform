import unittest

from prism.team.monitoring import configure, observe, utc


class Monitoring(unittest.TestCase):
    now = utc("2027-01-01T12:00:00Z")
    scope = dict(service="shop",environment="prod",digest="sha256:"+"a"*64)

    def test_connection_scope(self):
        base = dict(id="a",kind="active-alerts",origin="https://alerts.example")
        self.assertEqual(configure(dict(base,credential_env="PRISM_MONITOR_SHOP"))["id"],"a")
        for edits in (dict(credential_env="HOME"),dict(origin="http://alerts.example"),
                      dict(origin="https://x.example/path"),dict(origin="http://localhost",credential_env="PRISM_MONITOR_TEST"),
                      dict(origin="https://name:pass@example.com"),dict(query="arbitrary")):
            with self.subTest(edits=edits),self.assertRaises(ValueError):
                configure(dict(base,**edits))

    def test_response_scope_and_interval(self):
        src = dict(id="history",kind="alert-history",origin="http://localhost")
        data = dict(scope=self.scope,observed_at=self.now.isoformat(),complete=True,
                    start="2027-01-01T11:58:00Z",end=self.now.isoformat(),alerts=[])
        def read(changes):
            return observe(src,*self.scope.values(),utc("2027-01-01T11:58:00Z"),self.now,
                           lambda *args:dict(data,**changes))
        self.assertEqual(read({})["coverage"],"history")
        for edits in (dict(scope=dict(self.scope,digest="wrong")),dict(complete=False),
                      dict(end="2027-01-01T12:00:01Z"),dict(observed_at="2027-01-01"),
                      dict(alerts=[dict(at="2027-01-01T11:00:00Z",name="A",state="firing")])):
            with self.subTest(edits=edits),self.assertRaises(ValueError):
                read(edits)

    def test_prometheus_requires_an_exact_series_and_finite_sample(self):
        src = dict(id="p",kind="prometheus",origin="http://localhost",metric="up",unit="ratio")
        row = dict(metric=dict(self.scope,__name__="up"),values=[[self.now.timestamp(),"1"]])
        def read(rows):
            return observe(src,*self.scope.values(),self.now,self.now,
                           lambda *args:dict(status="success",data=dict(resultType="matrix",result=rows)))
        self.assertEqual(read([row])["value"],1)
        for rows in ([],[row,row],[dict(row,metric=[])],[dict(row,metric={})],[dict(row,values=[[self.now.timestamp(),"NaN"]])]):
            with self.assertRaises(ValueError):
                read(rows)
