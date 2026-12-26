"""Exercise HTTP request construction and crash-safe dispatch using an idempotent recording receiver."""
import io
import json
import sys
from pathlib import Path
from unittest.mock import patch
from phase4_share import request,URL
from phase6 import provision
from phase7_fixture import BACKUPS,Gateway
from prism.team import incidents
from workspace_browser import fixture_site as Site
from prism.team.sentinel import Sentinel
from prism.team.store import transaction


def run(work):
    team,tokens,config,_,_=provision(work)
    g=Gateway()
    site=Site(team,URL)
    reg=site.sentinel=Sentinel(team,clock=lambda:g.now,get=g.get)
    incidents.approve(team,tokens["alice"],"release","widget","oncall","https://alerts.example.invalid",None,reg.clock)
    dep=reg.register(tokens["alice"],dict(config,sources=BACKUPS[:1],alert_route="oncall"))
    seen={}
    requests=[]
    def receive(req,timeout):
        body=json.loads(req.data)
        key=req.get_header("Idempotency-key")
        assert body["incident"]==key and req.full_url=="https://alerts.example.invalid/v1/incidents"
        requests.append(key)
        if key not in seen:
            seen[key]=body
            raise TimeoutError("fixture accepted the notification")
        assert seen[key]==body
        return io.BytesIO(json.dumps(dict(incident=key,receipt="recorded-1")).encode())
    with patch("prism.team.incidents.build_opener") as opener:
        opener.return_value.open.side_effect=receive
        for _ in range(3):
            assert request(site,tokens["ben"],"/s/"+dep)[0]==200
            site=Site(team,URL)
            site.sentinel=Sentinel(team,clock=lambda:g.now,get=g.get)
    with transaction(team.path) as db:
        o=db.execute("SELECT * FROM alert_outbox").fetchone()
        assert len(requests)==2 and len(seen)==1 and o["attempts"]==2 and o["receipt"]=="recorded-1"
    print("PASS lost response; HTTP transport mocked; requests",requests,"unique deliveries",len(seen))
if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
