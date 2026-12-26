"""Installed first milestone, separate request credentials, real WSGI and a restarted service."""
import argparse
import base64
import io
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
from wsgiref.util import setup_testing_defaults

from phase4_fixture import SPEC, local_report
from prism.team import payload
from prism.team.store import Team
from workspace_browser import fixture_site as Site

URL = "http://127.0.0.1:8610"


def request(site, token, path="/", raw=None, approval=None, content_type="application/json", *, origin=None):
    env = {}
    setup_testing_defaults(env)
    env.update(HTTP_HOST=urlsplit(site.url).netloc,PATH_INFO=path,REQUEST_METHOD="POST" if raw is not None else "GET",
               HTTP_AUTHORIZATION="Basic "+base64.b64encode(("member:"+token).encode()).decode(),
               CONTENT_LENGTH=str(len(raw or b"")),CONTENT_TYPE=content_type,
               HTTP_X_PRISM_APPROVAL=approval or "")
    if origin is not None:
        env["HTTP_ORIGIN"] = origin
    env["wsgi.input"] = io.BytesIO(raw or b"")
    status = []
    body = b"".join(site(env,lambda code,headers:status.append(int(code.split()[0]))))
    return status[0],body


def setup(work):
    work.mkdir(mode=0o700)
    os.environ["PRISM_HOME"] = str(work/"scanner")
    repo,r = local_report(work)
    team = Team(work/"server"/"team.db")
    tokens = {actor:team.person(actor) for actor in SPEC["actors"]}
    for workspace,project,repository in (("release","widget","example/widget"),("other","private","example/private")):
        team.project(workspace,project,repository)
    for actor,role in (("alice","owner"),("ben","reviewer")):
        team.grant("release","widget",actor,role)
    team.grant("other","private","eve","owner")
    team.map("release","widget","alice",r["project"]["id"])
    return repo,r,team,tokens


def demo(work):
    repo,r,team,tokens = setup(work)
    site = Site(team,URL)
    raw = payload.preview(r["run_id"],"release","widget","example/widget")
    code = payload.approval(URL,raw)
    assert not team.list(tokens["alice"])  # preview/cancel performs no request
    for bad in (payload.approval(URL,raw+b" "),payload.approval(URL+"/",raw.replace(b"release",b"other")),
                payload.approval("http://localhost:8610",raw)):
        assert request(site,tokens["alice"],"/reports",raw,bad)[0] == 400
    assert not team.list(tokens["alice"])
    status,body = request(site,tokens["alice"],"/reports",raw,code)
    assert status == 201,body
    rid = json.loads(body)["id"]
    team = Team(team.path)
    site = Site(team,URL)
    path = "/r/"+rid
    assert request(site,tokens["ben"],path+"/export") == (200,raw)
    status,html = request(site,tokens["ben"],path)
    assert status == 200 and all(x.encode() in html for x in [SPEC["baseline"],"BLOCK","complete",rid])
    assert SPEC["private"].encode() not in html+raw
    assert request(site,tokens["eve"],path)[0] == 403
    assert request(site,tokens["eve"],path+"/export")[0] == 403
    assert rid.encode() not in request(site,tokens["eve"])[1]
    assert request(site,tokens["ben"],"/reports",raw,code)[0] == 403
    print("PASS shared",rid,"source",r["run_id"],"second reviewer ben; cross-workspace denied")
    return repo,r,team,tokens,rid


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("work",type=Path)
    demo(parser.parse_args().work)
