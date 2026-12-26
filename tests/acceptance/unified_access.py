"""Check bookmarks, project changes and token rotation against the installed workspace."""
import sys
from pathlib import Path

from phase4_share import setup
from prism.team.payload import preview
from prism.ui.workspace import Workspace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"integration"))
from test_workspace import Browser


def run(work):
    repo,report,team,tokens=setup(work)
    url="http://127.0.0.1:8541"
    rid=team.upload(tokens["alice"],preview(report["run_id"],"release","widget","example/widget"))
    team.grant("other","private","ben","reviewer")
    browser=Browser(Workspace(team,url))
    target="/r/"+rid
    browser.visit(target)
    assert browser.status==401
    browser.visit("/signin")
    record=browser.visit("/signin",{"token":tokens["ben"]})
    assert rid in record and "ben · release / widget · reviewer" in record
    assert str(repo) not in record
    browser.visit("/signin")
    browser.visit("/signin",{"project":"other/private"})
    assert rid not in browser.visit("/reviews")
    assert "release / widget" in browser.visit(target)
    assert rid in browser.visit("/reviews")
    team.person("ben")
    browser.visit(target+"/export")
    assert browser.status==401
    browser.visit("/signin")
    browser.visit("/signin",{"token":tokens["eve"]})
    browser.visit(target+"/export")
    assert browser.status==403
    print("PASS guest bookmark, sign-in return, explicit project switch, authorized deep link and rotated token",
          rid,report["run_id"])


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
