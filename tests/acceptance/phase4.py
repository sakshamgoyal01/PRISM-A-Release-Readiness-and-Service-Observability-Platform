"""Installed local service contract, including provider request counts and delivery reordering."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlencode

from phase4_share import URL,demo,request
from phase4_fixture import FIXTURES,SPEC
from prism import service
from prism.team import payload
from prism.team.operations import Operations
from prism.team.provider import StandIn
from prism.team.store import Team,transaction
from workspace_browser import fixture_site as Site


def run(work):
    repo,base,team,tokens,first=demo(work)
    ops=Operations(team)
    a,b,e=[tokens[k] for k in ("alice","ben","eve")]
    site=Site(team,URL,ops)
    remote=StandIn(str(team.path)+".provider","example/widget")
    import sys
    cli=Path(sys.executable).with_name("prism-team")
    subprocess.run([cli,"--db",team.path,"connect","release","widget","stand-in"],
                   env=dict(os.environ,PRISM_TEAM_TOKEN=a),check=True)
    head_a=base["project"]["revision"]["git"]
    remote.advance(17,repo,head_a)
    def csrf(token,rid):
        status,body=request(site,token,"/r/"+rid)
        assert status==200,(status,body)
        return re.search(rb'name="csrf" value="([^"]+)"',body)[1].decode()
    def action(token,rid,verb,*,nonce=None,**fields):
        form=urlencode(dict(verb=verb,csrf=csrf(token,rid) if nonce is None else nonce,**fields)).encode()
        return request(site,token,"/r/"+rid+"/action",form,content_type="application/x-www-form-urlencoded")
    def publish(rid,head,delivery):
        status,body=action(a,rid,"publish",head=head,pr=17,delivery=delivery)
        assert status==200,(status,body)
    def scan(source):
        return service.scan(source,policy=FIXTURES/"phase3/policy.json",environment="production",
                            evaluated_at="2027-01-01T00:00:00Z",checks=["gha.references"])
    def share(r):
        raw=payload.preview(r["run_id"],"release","widget","example/widget")
        result=request(site,a,"/reports",raw,payload.approval(URL,raw))
        assert result[0]==201,result
        return json.loads(result[1])["id"]
    def rows(path,sql):
        with transaction(path) as db:
            return [dict(row) for row in db.execute(sql)]
    def requests():
        return rows(remote.path,"SELECT * FROM reads")+rows(remote.path,"SELECT * FROM writes")
    publish(first,head_a,SPEC["delivery_a"])
    checks_a=rows(team.path,"SELECT * FROM checks")
    assert len(checks_a)==1 and checks_a[0]["state"]=="published"
    unchanged=requests()
    assert action(e,first,"rerun",nonce="invalid",head=head_a,run=1,attempt=1,pr=17)[0]==403
    assert action(b,first,"publish",head=head_a,pr=17,delivery="denied")[0]==403
    assert unchanged==requests()

    # Successful, acknowledged dispatch on A before exercising uncertain delivery on B.
    target_a = dict(pr=17,head=head_a,run=1,attempt=1)
    assert action(b,first,"rerun",**target_a)[0] == 200
    assert action(b,first,"rerun",**target_a)[0] == 200
    audit_a, = rows(team.path,"SELECT * FROM reruns")
    assert audit_a["receipt"] == "1/2" and audit_a["state"] == "accepted"
    script = repo/"tools/check.sh"
    old_mode = script.stat().st_mode
    script.chmod(old_mode ^ 0o100)
    mode_only = share(scan(repo))
    assert action(a,mode_only,"publish",head=head_a,pr=17,delivery="mode-only")[0]==400
    script.chmod(old_mode)
    edit=repo/"actions/build/action.yml"
    edit.parent.mkdir(parents=True)
    edit.write_text("name: fixture\n")
    dirty=share(scan(repo))
    assert action(a,dirty,"publish",head=head_a,pr=17,delivery="dirty")[0]==400
    archive=Path(shutil.make_archive(str(work/"dirty"),"zip",repo))
    zipped=scan(archive)
    team.map("release","widget","alice",zipped["project"]["id"])
    zip_id=share(zipped)
    assert action(a,zip_id,"publish",head=head_a,pr=17,delivery="dirty-zip")[0]==400
    env=dict(os.environ,GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM="1",GIT_AUTHOR_NAME="Fixture",
             GIT_COMMITTER_NAME="Fixture",GIT_AUTHOR_EMAIL="fixture@example.invalid",GIT_COMMITTER_EMAIL="fixture@example.invalid",
             GIT_AUTHOR_DATE="2026-12-02T00:00:00Z",GIT_COMMITTER_DATE="2026-12-02T00:00:00Z")
    subprocess.run(["git","add","actions"],cwd=repo,env=env,check=True)
    subprocess.run(["git","-c","commit.gpgsign=false","commit","-qm","restore action"],cwd=repo,env=env,check=True)
    exported=work/"committed.zip"
    with exported.open("wb") as out:
        subprocess.run(["git","archive","--format=zip","HEAD"],cwd=repo,stdout=out,check=True)
    zip_report=scan(exported)
    assert zip_report["project"]["revision"]["git"] is None
    team.map("release","widget","alice",zip_report["project"]["id"])
    exact_zip=share(zip_report)
    fixed=scan(repo)
    head_b=fixed["project"]["revision"]["git"]
    older=share(fixed)
    second=share(scan(repo))
    remote.advance(17,repo,head_b)
    assert action(b,first,"rerun",head=head_a,run=1,attempt=2,pr=17)[0]==400
    publish(exact_zip,head_b,"exact-zip")
    publish(second,head_b,SPEC["delivery_b"])
    publish(first,head_a,SPEC["delivery_a"])
    publish(first,head_a,SPEC["late_a"])
    publish(older,head_b,"older-same-head")
    assert rows(team.path,"SELECT * FROM heads")[0]["sha"]==head_b
    writes=rows(remote.path,"SELECT * FROM writes WHERE verb='check'")
    assert [json.loads(w["target"])["head_sha"] for w in writes]==[head_a,head_b,head_b]
    assert rows(team.path,"SELECT * FROM checks WHERE state='superseded'")[0]["report"]==older
    target=dict(pr=17,head=head_b,run=2,attempt=1)
    with transaction(remote.path) as db:
        db.execute("INSERT INTO faults VALUES(?)",(remote.repo,))
    nonce=csrf(b,second)
    with ThreadPoolExecutor(max_workers=3) as pool:
        result=list(pool.map(lambda _:action(b,second,"rerun",nonce=nonce,**target)[0],range(3)))
    assert result==[200]*3,result
    audit,=rows(team.path,"SELECT * FROM reruns WHERE run=2")
    assert audit["state"]=="pending" and audit["actor"]=="ben"
    team=Team(team.path)
    ops=Operations(team)
    site=Site(team,URL,ops)
    assert action(b,second,"reconcile",kind="rerun",key=audit["id"])[0]==200
    assert action(b,second,"rerun",**target)[0]==200
    audit,=rows(team.path,"SELECT * FROM reruns WHERE run=2")
    assert (audit["state"],audit["receipt"],audit["next_attempt"])==("accepted","2/2",2)
    reruns=rows(remote.path,"SELECT * FROM writes WHERE verb='rerun'")
    assert len(reruns)==2 and len({r["correlation"] for r in reruns})==2
    # A replay after project-role revocation cannot even poll the provider.
    team.grant("release","widget","ben","revoked")
    count=len(requests())
    assert request(site,b,"/r/"+second+"/export")[0]==403
    assert action(b,second,"rerun",nonce=nonce,**target)[0]==403 and len(requests())==count
    team.grant("release","widget","ben","reviewer")
    evidence=dict(heads=[head_a,head_b],reports=[first,second],checks=rows(team.path,"SELECT * FROM checks"),
                  deliveries=rows(team.path,"SELECT * FROM deliveries"),audit=[audit_a,audit],provider_writes=writes+reruns)
    for actor in ("alice","ben"):
        status,body=request(site,tokens[actor],"/r/"+second)
        assert status==200 and all(s.encode() in body for s in [head_b,"component tests","ben","2/2"])
        assert SPEC["private"].encode() not in body
        (work/f"{actor}.html").write_bytes(body)
    export_status, shared_export = request(site,b,"/r/"+second+"/export")
    assert export_status == 200 and SPEC["private"].encode() not in shared_export
    (work/"approved-export.json").write_bytes(shared_export)
    writes_before = requests()
    subprocess.run([cli,"--db",team.path,"disconnect","release","widget"],
                   env=dict(os.environ,PRISM_TEAM_TOKEN=a),check=True)
    assert action(b,second,"poll",nonce=nonce,pr=17)[0]==400 and len(requests())==len(writes_before)
    assert b"Connection disabled" in request(site,b,"/r/"+second)[1]
    subprocess.run([cli,"--db",team.path,"connect","release","widget","stand-in"],
                   env=dict(os.environ,PRISM_TEAM_TOKEN=a),check=True)
    print(json.dumps(evidence,indent=2))
    assert SPEC["private"] not in json.dumps(evidence)
    (work/"observed.json").write_text(json.dumps(evidence,indent=2))
    # Private demo credentials for an optional real-browser gate, never included in the evidence bundle.
    with open(work/"browser-access.json","x",opener=lambda p,f:os.open(p,f,0o600)) as out:
        json.dump(dict(tokens=tokens,id=second),out)
    print("PASS head ordering, dirty folder/ZIP, exact SHA, authorization, concurrency and lost-response recovery")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("work",type=Path)
    run(parser.parse_args().work.resolve())
