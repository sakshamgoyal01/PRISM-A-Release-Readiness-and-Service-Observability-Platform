"""Installed drills and incident recovery through authenticated team routes, with independent PDF verification."""
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlencode

from phase4_share import URL,request,setup
from phase7_fixture import BACKUPS,Gateway
from prism.team.sentinel import Sentinel
from prism.team.store import Team,transaction
from workspace_browser import fixture_site as Site

FIX=Path(__file__).resolve().parents[2]/"fixtures/phase8"
STOP="2027-01-02T10:00:00Z"
UP="2027-01-02T10:47:00Z"


def register(team,token,plan):
    cmd=[Path(sys.executable).parent/"prism-team","--db",team.path,"register-recovery-plan","release","widget",plan,FIX/"data.json"]
    return subprocess.check_output(cmd,env=dict(os.environ,PRISM_TEAM_TOKEN=token),text=True).strip()


def prepare(work):
    _,r,team,tokens=setup(work)
    site=Site(team,URL)
    fixture=Gateway()
    registry=Sentinel(team,clock=lambda:fixture.now,get=fixture.get)
    from phase6 import SPEC
    dep=registry.register(tokens["alice"],dict(workspace="release",project="widget",service="checkout",environment="production",
                          digest=SPEC["digest"],commit=SPEC["baseline_commit"],report=None,sources=BACKUPS[:1]))
    registry.read(tokens["ben"],dep,fetch=True)
    with transaction(team.path) as db:
        incident=db.execute("SELECT id FROM incidents WHERE resource='orders-backup'").fetchone()[0]
    plan=register(team,tokens["alice"],FIX/"plan.json")
    return team,tokens,site,incident,plan


def run(work):
    team,tokens,site,incident,pid=prepare(work)
    planpath="/recovery/plans/"+pid
    def post(actor,path,**params):
        token=tokens[actor]
        csrf=hmac.new(token.encode(),path.encode(),hashlib.sha256).hexdigest()
        return request(site,token,path,urlencode(dict(csrf=csrf,**params)).encode(),content_type="application/x-www-form-urlencoded")
    def reports():
        return site.recovery.plan_view(tokens["alice"],pid)[-1]
    def start(kind="drill",skip=False,inc=""):
        args=dict(verb="run",type=kind,backup="A",interrupted=STOP,available=UP,incident=inc)
        if skip:
            args["skip"]="yes"
        assert post("alice",planpath,**args)[0]==303
        return reports()[0]
    def rp(rid):
        return "/recovery/runs/"+rid
    def review(rid,decision,owner=""):
        return post("ben",rp(rid),verb="review",handback=decision,owner=owner)[0]
    def compare_exports(rid,name):
        base=rp(rid)+"/2"
        saved=site.recovery.read(tokens["ben"],rid,2)
        for ext in ("json","pdf"):
            url=base+"."+ext
            code,body=request(site,tokens["ben"],url)
            assert code==200
            assert request(site,tokens["eve"],url)[0]==403
            (work/(name+"."+ext)).write_bytes(body)
        raw=(work/(name+".json")).read_bytes()
        assert json.loads(raw)==saved
        attached=work/(name+"-attached.json")
        subprocess.run(["pdfdetach","-savefile","report.json","-o",attached,work/(name+".pdf")],check=True)
        assert attached.read_bytes()==raw
        text=subprocess.check_output(["pdftotext","-layout",work/(name+".pdf"),"-"],text=True)
        assert all(str(x) in text for x in (rid,saved["reviewer"],saved["type"],"revision 2",saved["handback"],saved["plan_sha256"]))
        for k in ("rto","rpo"):
            o=saved[k]
            assert re.search(fr'{k.upper()}\s+observed {o["observed_minutes"]:g} min\s+target {o["target_minutes"]} min\s+{o["outcome"]}',text)
        return hashlib.sha256(raw).hexdigest()
    assert post("alice",planpath,verb="approve")[0]==403
    assert post("ben",planpath,verb="approve")[0]==303
    assert post("ben",planpath,verb="run",type="drill",backup="A",interrupted=STOP,available=UP)[0]==403
    assert request(site,tokens["eve"],planpath)[0]==403
    original=start()
    orig=site.recovery.read(tokens["alice"],original)
    assert [orig[k]["observed_minutes"] for k in ("rto","rpo")]==[47,18]
    assert orig["execution"]["responses"][-1]["response"]["id"]=="order-3"
    assert review(original,"return","alice")==400
    assert review(original,"hold","alice")==303
    oldhash=compare_exports(original,"original")
    unchanged=(work/"original.pdf").read_bytes()
    action=site.recovery.read(tokens["alice"],original)["corrective_action"]
    missing=start(skip=True)
    unverified=site.recovery.read(tokens["alice"],missing)
    assert all(unverified[k]["outcome"]=="UNVERIFIED" for k in ("rto","rpo"))
    assert review(missing,"return")==400 and review(missing,"hold")==303
    linked=start("incident",inc=incident)
    assert review(linked,"hold","alice")==303
    assert site.recovery.read(tokens["ben"],linked)["incident"]==incident
    compare_exports(linked,"incident")
    # Another project's real incident cannot be used as a link.
    from phase6 import SPEC
    gateway=Gateway()
    other=Sentinel(team,clock=lambda:gateway.now,get=gateway.get)
    did=other.register(tokens["eve"],dict(workspace="other",project="private",service="checkout",environment="production",
                       digest=SPEC["digest"],commit=SPEC["baseline_commit"],report=None,sources=BACKUPS[:1]))
    other.read(tokens["eve"],did,fetch=True)
    with transaction(team.path) as db:
        foreign=db.execute("SELECT id FROM incidents WHERE w='other'").fetchone()[0]
    assert post("alice",planpath,verb="run",type="incident",incident=foreign,backup="A",interrupted=STOP,available=UP)[0]==403
    v2=json.loads((FIX/"plan.json").read_bytes())
    v2.update(version=2,rpo_minutes=20)
    (work/"v2.json").write_text(json.dumps(v2))
    next_plan=register(team,tokens["alice"],work/"v2.json")
    assert post("ben","/recovery/plans/"+next_plan,verb="approve")[0]==303
    replay=start()
    repeated=site.recovery.read(tokens["alice"],replay)
    assert repeated["simulated"]==orig["simulated"] and all(repeated[k]==orig[k] for k in ("rto","rpo","plan_sha256","dataset_sha256"))
    assert repeated["execution"]["target_id"]!=orig["execution"]["target_id"] and repeated["execution"]["isolated_target_removed"]
    assert post("alice","/recovery/plans/"+next_plan,verb="run",type="drill",backup="A",interrupted=STOP,available=UP)[0]==303
    alternative=site.recovery.plan_view(tokens["alice"],next_plan)[-1][0]
    assert site.recovery.read(tokens["ben"],alternative)["rpo"]==dict(target_minutes=20,observed_seconds=1080,observed_minutes=18,outcome="PASS")
    assert linked.encode() in request(site,tokens["ben"],"/i/"+incident)[1]
    for rid in (original,linked,missing):
        assert request(site,tokens["eve"],rp(rid))[0]==403
        assert post("eve",rp(rid),verb="review",handback="return")[0]==403
    assert post("eve",rp(original),verb="retest",backup="B",available=UP)[0]==403
    assert post("alice",rp(original),verb="retest",backup="B",available=UP)[0]==303
    fresh=reports()[0]
    assert review(fresh,"return")==303
    revised=site.recovery.read(tokens["ben"],fresh)
    assert revised["retest_of"]==action["id"] and revised["plan_id"]==pid
    assert revised["rpo"]["observed_minutes"]==5 and revised["rpo"]["outcome"]=="PASS"
    assert revised["execution"]["target_id"]!=orig["execution"]["target_id"]
    compare_exports(fresh,"retest")
    site=Site(Team(team.path),URL)
    assert compare_exports(original,"reopened")==oldhash and (work/"reopened.pdf").read_bytes()==unchanged
    status, retest_page = request(site,tokens["ben"],rp(fresh))
    assert status==200 and f'href="{rp(original)}">Original recovery report'.encode() in retest_page
    assert site.recovery.links(tokens["ben"],original)[0]["resolved_by"]==fresh
    assert site.recovery.read(tokens["alice"],original,1)==orig
    result=dict(original=original,incident_report=linked,incident=incident,unverified=missing,retest=fresh,plan=pid,
                next_plan=next_plan,corrective_action=action,original_export_sha256=oldhash,original_replay=replay,version2_control=alternative,revision=2)
    (work/"observed.json").write_text(json.dumps(result,indent=2))
    (work/"unverified.json").write_text(json.dumps(site.recovery.read(tokens["ben"],missing),indent=2))
    assert post("alice",planpath,verb="run",type="drill",backup="A",interrupted=STOP,available="2027-01-02T09:59:00Z")[0]==303
    inconsistent=site.recovery.read(tokens["alice"],reports()[0])
    assert inconsistent["rto"]["outcome"]=="UNVERIFIED" and inconsistent["rpo"]["observed_minutes"]==18
    (work/"inconsistent.json").write_text(json.dumps(inconsistent,indent=2))
    reopened={}
    for actor in ("alice","ben"):
        raw=subprocess.check_output([sys.executable,Path(__file__).with_name("phase8_reopen.py"),work],
                                    env=dict(os.environ,PRISM_TEAM_TOKEN=tokens[actor]))
        reopened[actor]=json.loads(raw)
    assert reopened["alice"]==reopened["ben"]
    (work/"process-reopen.json").write_text(json.dumps(reopened,indent=2))
    print("PASS installed orders restore, immutable review, same-project incident, linked retest, "
          "PDF/JSON comparisons and authorization",json.dumps(result))

if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
