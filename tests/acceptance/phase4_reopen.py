"""Reopen the fixture in a fresh installed process using the normal authenticated WSGI routes."""
import argparse
import json
from pathlib import Path

from phase4_share import URL,request
from prism.team.operations import Operations
from prism.team.store import Team
from workspace_browser import fixture_site as Site

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("work",type=Path)
    parser.add_argument("actor",choices=("alice","ben"))
    args=parser.parse_args()
    access=json.loads((args.work/"browser-access.json").read_text())
    team=Team(args.work/"server/team.db")
    site=Site(team,URL,Operations(team))
    path="/r/"+access["id"]
    token=access["tokens"][args.actor]
    status,body=request(site,token,path)
    assert status==200 and b"component tests" in body and b"2/2" in body
    status,export=request(site,token,path+"/export")
    assert status==200 and export==(args.work/"approved-export.json").read_bytes()
    d=json.loads(export)
    print(args.actor,access["id"],d["revision"],d["decision"],d["coverage"],"export matched")
