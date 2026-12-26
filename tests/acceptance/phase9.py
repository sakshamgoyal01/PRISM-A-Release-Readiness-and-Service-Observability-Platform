"""Installed synthetic pilot, controlled UTC, recorded outbound transport and disposable stores."""
import contextlib
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime,timedelta,timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from pilot_first import provision,post
from pilot_legacy import hashes, incident_content
from phase4_share import URL,request
from phase8 import STOP,UP
from prism import __version__, service
from prism.advice import providers
from prism.cli.main import main as cli
from prism.team.web import Site
from prism.team.store import Team

BIN=Path(sys.executable).parent
HERE=Path(__file__).resolve().parent

def sha(data): return hashlib.sha256(data).hexdigest()

def command(*args,env=None,code=0):
    proc=subprocess.run(args,env=env,capture_output=True,text=True)
    assert proc.returncode==code,(args[0],proc.returncode,proc.stderr[-1500:])
    return proc.stdout.strip()

def json_digest(value): return sha(json.dumps(value,sort_keys=True).encode())

def run(root,old):
    root.mkdir(mode=0o700)
    command(old,HERE/"pilot_legacy.py","seed",root)
    info=json.loads((root/"private.json").read_bytes())
    tokens=info["tokens"]
    # Stop the old instance, snapshot and restore to a separate upgrade location.
    base=root/"legacy/server/team.db"
    db=root/"upgraded/team.db"
    def backup(path,bundle): command(BIN/"prism-team","--db",path,"backup-pilot",root/bundle)
    def restore(path,bundle): command(BIN/"prism-team","--db",path,"restore-pilot",root/bundle)
    backup(base,"pre-upgrade")
    restore(db,"pre-upgrade")
    site=Site(Team(db),URL)
    # The integrated workspace has new navigation and styles. Require identical
    # incident content and byte-identical structured/PDF evidence across versions.
    exports={url:digest for url,digest in info["exports"].items() if url!="/i/"+info["incident"]}
    assert hashes(site,tokens["ben"],exports)==exports
    assert incident_content(site,tokens["ben"],info["incident"])==info["incident_content"]
    team,tokens,rid,key,changed=provision(root/"production",site.team,tokens)
    pid=command(BIN/"prism-team","--db",db,"register-pilot","release","widget","orders","alice","pat","ben",
                rid,key,info["recovery"],"2",env=dict(os.environ,PRISM_TEAM_TOKEN=tokens["pat"]))
    basepath="/pilots/"+pid
    start=datetime.now(timezone.utc).replace(microsecond=0)+timedelta(minutes=2)
    now=start
    def restart(): return Site(Team(db,clock=lambda:now),URL)
    site=restart()
    def action(actor,path,**fields): return post(site,tokens[actor],path,path,**fields)[0]
    def get(actor,path,code=200):
        status,body=request(site,tokens[actor],path)
        assert status==code,(path,status,code)
        return body
    def audit(): return json.loads(get("ben",basepath+"/audit"))
    def control(name): return next(c for c in audit()["controls"] if c["control"]==name)
    def attest(name,outcome,artifact):
        assert action("pat",basepath,verb="attest",control=name,outcome=outcome,artifact=json.dumps(artifact))==303
    assert pid.encode() not in get("eve","/")
    get("eve",basepath+"/audit",403)
    assert action("alice",basepath,verb="roster")==403 and action("ben",basepath,verb="roster")==303
    assert control("access")["underlying"]=="PASS"
    site.team.grant("release","widget","eve","revoked")
    assert control("access")["underlying"]=="CHANGED"
    assert action("ben",basepath,verb="roster")==303

    # Preview then cancel by leaving the preview; a subsequent explicit approval performs one recorded request.
    source=team.read(tokens["ben"],rid)["source"]
    report=service.read(source)
    marker=b"private-pilot-marker"
    assert marker in str(report["project"]).encode()
    share=get("ben","/r/"+rid+"/export")
    assert marker not in share
    sent=[]
    def transport(req,timeout):
        sent.append(req.data)
        return io.BytesIO(b'{"choices":[{"message":{"content":"Synthetic advice"}}]}')
    args=["recommend",source,"--provider","openai","--model","pilot-fixture"]
    with patch.dict(os.environ,OPENAI_API_KEY="synthetic-only"),patch("prism.advice.providers.build_opener") as mock:
        mock.return_value.open.side_effect=transport
        with contextlib.redirect_stdout(io.StringIO()) as output:
            assert cli(args)==0 and not sent
            assert marker not in output.getvalue().encode()
            body=providers.request_body(report,"openai","pilot-fixture")
            assert cli(args+["--send","--approve",providers.approval_token(body)])==0
        assert sent==[json.dumps(body).encode()] and marker not in sent[0] and b"TF_PRIVATE" not in sent[0]
    privacy=dict(source=source,shared_report=rid,approved_export_sha256=sha(share),provider="openai",model="pilot-fixture",
                 approved_request=body,request_sha256=sha(sent[0]),cancel_calls=0,approved_calls=len(sent),transport="recording")
    attest("sharing","PASS",privacy)
    reference=control("sharing")["evidence"]
    receipt_url=basepath+"/evidence/"+reference
    receipt=get("ben",receipt_url)
    get("eve",receipt_url,403)
    attest("restore","FAIL",{"exercise":"restore","result":"awaiting-rehearsal","internal_note":"private-receipt-fixture"})
    private_receipt=basepath+"/evidence/"+control("restore")["evidence"]
    assert b"private-receipt-fixture" in get("ben",private_receipt)
    assert b"private-receipt-fixture" not in get("ben",basepath+"/audit")
    end=start+timedelta(hours=1)
    assert action("ben",basepath,verb="waive",control="restore",expires=end.isoformat(),reason="scheduled-retest")==303
    now=end-timedelta(seconds=1)
    before_exception=control("restore")
    assert before_exception["outcome"]=="WAIVED"
    now=end
    at_exception=control("restore")
    assert at_exception["outcome"]=="FAIL" and at_exception["exception"]["status"]=="expired"

    first=uuid4().hex
    checkpointfile=root/"checkpoint-private.json"
    checkpointfile.write_text(json.dumps(dict(db=str(db),token=tokens["pat"],path=basepath,operation=first)))
    checkpointfile.chmod(0o600)
    command(sys.executable,__file__,"interrupt",checkpointfile,code=75)
    site=restart()
    path=basepath+"/reviews/"+first
    assert not json.loads(get("ben",path+".json"))["report"]
    assert action("pat",basepath,verb="checkpoint",operation=first)==303
    assert action("pat",path,verb="finish")==303 and action("pat",path,verb="finish")==303
    record=json.loads(get("ben",path+".json"))
    assert record["report"]["decision"]=="BLOCK" and record["report"]["open_recovery_actions"]
    assert action("pat",path,verb="sign",digest=record["sha256"],decision="endorse")==403
    assert action("ben",path,verb="sign",digest=record["sha256"],decision="hold")==303
    original=get("ben",path+".json")
    assert len(site.pilot.view(tokens["ben"],pid)[2])==1
    get("eve",path+".json",403)

    # Capture all permitted route representations, including still-live receipt bytes.
    routes=list(info["exports"])+["/r/"+rid+"/export","/r/"+rid+"/approvals",path+".json",receipt_url]
    expected=hashes(site,tokens["ben"],routes)
    backup(db,"candidate-backup")
    restored=root/"restored/team.db"
    restore(restored,"candidate-backup")
    restored_site=Site(Team(restored,clock=lambda:now),URL)
    observed=hashes(restored_site,tokens["ben"],routes)
    denied={url:request(restored_site,tokens["eve"],url)[0] for url in routes}
    assert observed==expected and all(v==403 for v in denied.values())
    restore(root/"rollback/team.db","pre-upgrade")
    command(old,HERE/"pilot_legacy.py","rollback",root)
    rollback=dict(before="0.10.0rc1",after=__version__,rolled_back_to="0.10.0rc1",pre_upgrade_exports=info["exports"],
                  backup_manifest=sha((root/"pre-upgrade/manifest.json").read_bytes()))
    # Exercise a credential used successfully by the same client before its exclusive expiry.
    boundary=start+timedelta(days=1)
    session=team.person("temporary",boundary.isoformat())
    team.grant("release","widget","temporary","reviewer")
    now=boundary-timedelta(seconds=1)
    permitted=request(site,session,receipt_url)
    assert permitted==(200,receipt)
    now=boundary
    expired_status=request(site,session,receipt_url)[0]
    assert expired_status==403
    get("ben",receipt_url,410)
    get("ben",private_receipt,410)
    assert control("sharing")["underlying"]=="EXPIRED" and control("sharing")["digest"]==sha(receipt)
    assert get("ben",path+".json")==original
    get("eve",receipt_url,403)

    # Review a validated corrective retest and regenerate receipts after expiry.
    plan=info["plan"]
    orig=site.recovery.read(tokens["ben"],info["recovery"])
    retest=site.recovery.start(tokens["alice"],plan,"drill","B",STOP,UP,action=orig["corrective_action"]["id"])
    site.recovery.review(tokens["ben"],retest,"return","alice")
    assert action("ben",basepath,verb="roster")==303
    attest("sharing","PASS",privacy)
    attest("restore","PASS",expected)
    attest("rollback","PASS",rollback)
    second=uuid4().hex
    assert action("pat",basepath,verb="checkpoint",operation=second,parent=first)==303
    final=basepath+"/reviews/"+second
    assert action("pat",final,verb="finish")==303
    record=json.loads(get("ben",final+".json"))
    assert record["report"]["decision"]=="PASS" and record["report"]["parent"]==first
    assert action("ben",final,verb="sign",digest=json.loads(original)["sha256"],decision="endorse")==400
    assert action("ben",final,verb="sign",digest=record["sha256"],decision="endorse")==303
    site=restart()
    assert get("ben",path+".json")==original
    signed=json.loads(get("ben",final+".json"))
    assert signed["signature"]["scope"]==pid and signed["signature"]["revision"]==2
    changed_body=json.loads(site.team.read(tokens["alice"],changed)["body"])
    from prism.infra.shared import changes
    changed_key=next(k for k,i in changes(changed_body) if i["approval"]=="pending")
    assert action("pat",basepath,verb="submit",report=changed,change=changed_key)==403
    assert action("alice",basepath,verb="submit",report=changed,change=changed_key)==303
    assert control("approval")["outcome"]=="PENDING" and audit()["decision"]=="BLOCK"
    assert json.loads(get("ben",final+".json"))==signed
    assert action("alice",basepath,verb="submit",report=rid,change=key)==303
    for name,data in (("blocked",json.loads(original)),("passing",signed),("restore",expected),("rollback",rollback),
                      ("sharing",privacy),("audit",audit())):
        (root/(name+".json")).write_text(json.dumps(data,indent=2))
    with sqlite3.connect(db) as conn:
        remaining,=conn.execute("SELECT count(*) FROM pilot_events WHERE id=? AND body IS NOT NULL",(reference,)).fetchone()
        completions,=conn.execute("SELECT count(*) FROM pilot_requests WHERE id=? AND review IS NOT NULL",(first,)).fetchone()
    assert remaining==0 and completions==1
    details=dict(exception_before=before_exception,exception_at=at_exception,credential_expiry=boundary.isoformat(),
                 before_expiry_status=permitted[0],at_expiry_status=expired_status,expired_receipt_status=request(site,tokens["ben"],receipt_url)[0],
                 expired_receipt_bodies=remaining,checkpoint=first,interrupted_exit=75,completed_rows=completions,
                 original_report_sha256=sha(original),reopened_original_sha256=sha(get("ben",path+".json")),
                 before_backup=expected,restored=observed,foreign_workspace_status=denied,
                 signed_report_sha256=sha(get("ben",final+".json")),synthetic=True)
    (root/"operational-results.json").write_text(json.dumps(details,indent=2))
    private=dict(db=str(db),tokens=tokens,pid=pid,rid=rid,changed=changed,first=first,second=second,
                 receipt=reference,incident=info["incident"])
    (root/"browser-private.json").write_text(json.dumps(private))
    (root/"browser-private.json").chmod(0o600)
    print("PASS pilot",pid,"blocked",first,"passing",second,"recovery retest",retest,"interruption exit 75")


if __name__=="__main__":
    if sys.argv[1]=="interrupt":
        d=json.loads(Path(sys.argv[2]).read_bytes())
        result=post(Site(Team(d["db"]),URL),d["token"],d["path"],d["path"],verb="checkpoint",operation=d["operation"])
        assert result[0]==303
        os._exit(75)
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).absolute())
