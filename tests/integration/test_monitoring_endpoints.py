"""Owner endpoint connection through the team site, including the initial evidence."""
import hashlib
import hmac
import io
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from prism.team.store import Team
from prism.team.web import Site


class EndpointTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        team = Team(Path(directory.name) / "team.db")
        team.project("ops", "shop", "example/shop")
        self.owner = team.person("owner")
        self.reviewer = team.person("reviewer")
        for actor in ("owner", "reviewer"):
            team.grant("ops", "shop", actor, actor)
        self.site = Site(team, "http://localhost")
        self.deployment = self.site.sentinel.register(self.owner, dict(
            workspace="ops", project="shop", service="checkout", environment="prod",
            digest="sha256:"+"a"*64, commit="b"*40, report=None,
            sources=[dict(id="existing", kind="active-alerts", origin="https://alerts.example")]))
        self.requests = []

        def fetch(url, source):
            parsed = urlsplit(url)
            self.requests.append(parsed.path)
            query = parse_qs(parsed.query)["query"][0]
            self.assertEqual(query, 'up{job="api",instance="api:8080"}[5m]')
            labels = dict(__name__="up", job="api", instance="api:8080")
            return dict(status="success", data=dict(resultType="matrix", result=[
                dict(metric=labels, values=[[self.site.sentinel.clock().timestamp()-1,"1"]])]))
        self.site.sentinel.get = fetch

    def connect(self, token, **changes):
        csrf = hmac.new(token.encode(), ("schedule/"+self.deployment).encode(), hashlib.sha256).hexdigest()
        fields = dict(csrf=csrf, action="connect", provider="prometheus", id="health",
                      origin="https://metrics.example", metric="up", unit="status", job="api", instance="api:8080")
        fields.update(changes)
        body = urlencode(fields).encode()
        env = {"REQUEST_METHOD":"POST", "PATH_INFO":f"/s/{self.deployment}/schedules",
               "HTTP_AUTHORIZATION":"Bearer "+token, "wsgi.input":io.BytesIO(body),
               "CONTENT_LENGTH":str(len(body)), "HTTP_ORIGIN":self.site.url}
        status = []
        self.site(env, lambda code,headers: status.append(code))
        return int(status[0].split()[0])

    def test_connect_both_providers_and_reopen_readings(self):
        self.assertEqual(self.connect(self.owner),303)
        self.assertEqual(self.connect(self.owner,provider="grafana",id="grafana",datasource_uid="prom-main"),303)
        _,_,history = self.site.sentinel.read(self.reviewer,self.deployment)
        self.assertEqual([r["observation"]["value"] for r in history],[1,1])
        self.assertEqual(self.requests,["/api/v1/query","/api/datasources/proxy/uid/prom-main/api/v1/query"])
        self.assertEqual(self.connect(self.owner),400)
        self.assertEqual(len(self.requests),2)

    def test_denied_and_failed_connections_leave_no_source_or_reading(self):
        self.assertEqual(self.connect(self.reviewer),403)
        self.assertEqual(self.connect(self.owner,provider="grafana",datasource_uid="../bad"),400)
        self.assertEqual(self.requests,[])
        self.site.sentinel.get = lambda url,source: {"status":"error"}
        self.assertEqual(self.connect(self.owner),400)
        deployment,_,history = self.site.sentinel.read(self.owner,self.deployment)
        self.assertNotIn('"health"',deployment["sources"])
        self.assertEqual(history,[])

    def test_diagnostics_and_connection_credential_binding(self):
        from datetime import datetime, timezone
        from unittest.mock import patch
        from prism.team import monitoring
        source=dict(kind="prometheus",id="api",metric="up",unit="status",
                    origin="https://metrics.example",job="api",instance="api:8080")
        stamp=datetime.now(timezone.utc)
        labels=dict(job="api",instance="api:8080",__name__="up")
        row=dict(metric=labels,values=[[stamp.timestamp()-310,"1"]])
        for rows,diagnosis in (([],"No matching"),([row,row],"Multiple"),([row],"stale")):
            with self.assertRaisesRegex(monitoring.SourceFailure,diagnosis):
                monitoring.observe(source,"svc","prod","digest",stamp,stamp,
                    lambda *_:dict(status="success",data=dict(resultType="matrix",result=rows)))
        with patch.dict("os.environ",PRISM_MONITOR_API="private-token",PRISM_MONITOR_API_ORIGIN="https://another.example"), patch.object(monitoring,"build_opener") as opener:
            with self.assertRaisesRegex(monitoring.SourceFailure,"destination"):
                monitoring.get_json(source["origin"]+"/api/v1/query",dict(source,credential_env="PRISM_MONITOR_API"))
            opener.assert_not_called()
