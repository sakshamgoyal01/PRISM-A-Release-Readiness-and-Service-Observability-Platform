"""Installed unified workspace with cookie sessions and a controlled clock at exact UTC boundaries."""
import os
import json
import sys
from datetime import timedelta
from pathlib import Path
from continuous import START, clock, setup, rows, respond, count
from prism.team.worker import tick
from prism.ui.workspace import Workspace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"integration"))
from test_workspace import Browser


def run(work):
    work.mkdir()
    os.chdir(work)
    def at(delta):
        Path("clock").write_text((START+delta).isoformat())
    at(timedelta())
    site,t,ids=setup("http://127.0.0.1:9899")
    ws=Workspace(site.team,"http://127.0.0.1:8541")
    ws.sentinel.clock=clock
    ws.sentinel.get=respond
    path="/s/"+ids[0]+"/schedules"
    saved="/s/"+ids[0]+"/saved"
    def sign(token):
        browser=Browser(ws)
        browser.visit("/signin")
        browser.visit("/signin",{"token":token},origin=ws.url)
        assert browser.status==200
        return browser
    owner=sign(t["alice"])
    other=sign(t["eve"])
    fields=dict(source="depth",action="enable",placement="shared",interval=60)
    owner.visit(path)
    owner.visit(path,fields,origin="https://different.invalid")
    assert owner.status==401 and not rows("SELECT * FROM collection_audit")
    owner.visit(path)
    owner.visit(path,fields,origin=ws.url)
    assert owner.status==200
    approved=json.loads(rows("SELECT settings FROM schedule_settings")[0][0])
    assert (approved["workspace"],approved["response_bytes"],approved["pending_per_lane"],approved["credential_ref"])==("acme",262144,1,None)
    other.visit(path)
    assert other.status==403
    tick(ws.sentinel,"host")
    at(timedelta(hours=2,seconds=-1))
    assert "alice" in owner.visit(path) and owner.status==200
    at(timedelta(hours=2))
    owner.visit(path)
    assert owner.status==401
    tick(ws.sentinel,"host")
    assert count()==1
    reviewer=sign(site.team.person("ben"))
    at(timedelta(days=1,seconds=-1))
    assert "7.0 jobs" in reviewer.visit(saved)
    at(timedelta(days=1))
    rendered=reviewer.visit(saved)
    assert "7.0 jobs" not in rendered and "evidence expired" in rendered
    assert rows("SELECT state,result FROM samples")==[("expired",None)]
    assert rows("SELECT actor,action FROM collection_audit")==[("alice","enable")]
    print("PASS installed Workspace through WSGI: foreign origin and workspace denied, no unauthorized audit writes; existing owner session expires at 12:00 UTC, last provider count 1. Sample available until 09:59:59 next day, metadata-only at 10:00.")

if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
