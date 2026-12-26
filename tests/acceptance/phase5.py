"""Installed Phase 5 CLI, restarted AppTest and team WSGI acceptance."""
import base64
import hashlib
import hmac
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlencode
from unittest.mock import patch

import yaml
from phase4_share import URL, request
from prism.advice.providers import evidence
from prism.infra.shared import changes
from prism.team.client import upload
from prism.team.store import Team
from workspace_browser import fixture_site as Site

FIX = Path(__file__).resolve().parents[2] / "fixtures/phase5"
BIN = Path(sys.executable).parent
DB = "aws_db_instance.orders"


def guard(data):
    secret = list(yaml.safe_load_all((FIX/"inputs/workloads.yaml").read_bytes()))[-1]
    markers = ["TF_PRIVATE_FIXTURE_725", "TF_AFTER_FIXTURE_942", "MALFORMED_PRIVATE_FIXTURE_577",
               secret["data"]["primary"], base64.b64decode(secret["data"]["primary"]).decode(),
               secret["stringData"]["secondary"]]
    for number, marker in enumerate(markers):
        assert marker.encode() not in data, f"Privacy assertion {number} failed"


def cli(*args, code):
    proc = subprocess.run([BIN/args[0], *args[1:]], capture_output=True)
    guard(proc.stdout + proc.stderr)
    assert proc.returncode == code, (args[0:2],proc.returncode,proc.stderr[:300])
    return proc.stdout


def app(rid):
    from prism import ui
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(Path(ui.__file__).with_name("app.py")), default_timeout=30)
    at.query_params["run"] = rid
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    rendered = "\n".join(str(element.value) for tag in ("text","header","subheader","markdown","code","error",
                                                        "warning","success","info","dataframe")
                         for element in at.get(tag))
    guard(rendered.encode())
    for value in (rid, DB, "pending ben", "match", "partial", "workloads.yaml:1", "BLOCK"):
        assert value in rendered, value
    print(rendered)


def run(work):
    work.mkdir(mode=0o700)
    os.environ["PRISM_HOME"] = str(work/"scanner")
    inputs = work/"inputs"
    shutil.copytree(FIX/"inputs", inputs)
    policy = ["--policy", FIX/"policy.json","--environment","production"]
    def scan(path, *opts):
        return json.loads(cli("prism","scan",path,*policy,*opts,"--json",code=2))
    offline = scan(inputs/"plan.json")
    assert offline["infrastructure"][0]["drift"]["state"] == "unknown"
    assert offline["coverage"]["state"] == "complete"
    assert scan(inputs/"workloads.yaml")["infrastructure"][0]["approver"] == "ben"
    opts = ["--infrastructure","--inventory-config",FIX/"inventory.json"]
    inventory_results = {}
    cfg = work/"connection.json"
    for case, state in (("different","different"), ("partial","unknown"), ("unavailable","unknown")):
        config = json.loads((FIX/"inventory.json").read_bytes())
        if case == "different":
            config["response"]["DBInstances"][0]["AllocatedStorage"] = 30
        elif case == "partial":
            del config["response"]["DBInstances"][0]["StorageEncrypted"]
        else:
            config["response"] = None
        cfg.write_text(json.dumps(config))
        sample = scan(inputs/"plan.json","--inventory-config",cfg)
        db = sample["infrastructure"][0]
        assert db["drift"]["state"] == state and db["approval"] == "pending"
        assert sample["coverage"]["state"] == ("complete" if case == "different" else "partial")
        inventory_results[case] = dict(run=sample["run_id"], coverage=sample["coverage"]["state"], drift=db["drift"])
    (work/"inventory-cases.json").write_text(json.dumps(inventory_results,indent=2))
    r = scan(inputs,*opts)
    rid = r["run_id"]
    archive = work/"snapshot.zip"
    with zipfile.ZipFile(archive,"w") as package:
        for f in sorted(inputs.iterdir()):
            package.write(f, "wrapped/"+f.name)
    zipped = scan(archive,*opts)
    for key in ("infrastructure","findings","coverage","decision","decision_rationale"):
        assert r[key] == zipped[key],key
    revision = r["project"]["revision"]["snapshot"]
    assert zipped["project"]["revision"]["snapshot"] == revision
    assert r["coverage"]["state"] == "partial" and "broken.yaml" in str(r["coverage"])
    database,bucket,privileged,safe,secret = r["infrastructure"]
    assert database["drift"]["state"] == "match" and database["owner"] == "data-platform"
    assert bucket["owner"] is None and safe["approval"] == "not-required"
    assert [i["resource"] for i in (privileged,safe,secret)] == [
        "v1/Pod/payments/api","v1/Pod/sandbox/api","v1/Secret/payments/token"]
    for name,data in (("cli.txt",cli("prism","show",rid,code=2)),
                      ("report.json",cli("prism","show",rid,"--json",code=2)),
                      ("advice.json",json.dumps(evidence(r)).encode())):
        guard(data)
        (work/name).write_bytes(data)
    for stage in ("initial","reopened"):
        view = subprocess.run([sys.executable,__file__,"--app",rid],capture_output=True)
        guard(view.stdout+view.stderr)
        assert view.returncode == 0,view.stderr.decode()[-1000:]
        (work/(stage+".txt")).write_bytes(view.stdout)
    store = Team(work/"server/team.db")
    tokens = {p:store.person(p) for p in ("alice","ben","eve")}
    for ws,proj,repo in (("release","widget","example/widget"),("other","private","example/private")):
        store.project(ws,proj,repo)
    store.grant("release","widget","alice","owner")
    store.grant("release","widget","ben","reviewer")
    store.grant("other","private","eve","owner")
    store.map("release","widget","alice",r["project"]["id"])
    site = Site(store,URL)
    def share(run):
        dest, content = cli("prism-team","preview",run,"release","widget","example/widget","--origin",URL,
                            code=0).split(b"\n",1)
        raw, approval = content.rsplit(b"\nApproval ",1)
        def transport(req,timeout):
            assert req.data == raw and req.full_url == URL+"/reports"
            actor = req.get_header("Authorization").removeprefix("Bearer ")
            status,body = request(site,actor,"/reports",req.data,req.get_header("X-prism-approval"))
            assert status == 201,body
            return io.BytesIO(body)
        with patch("prism.team.client.build_opener") as opener:
            opener.return_value.open.side_effect = transport
            shared = upload(dest.decode(),tokens["alice"],raw,approval.strip().decode())
        return shared,raw
    assert not store.list(tokens["alice"])
    shared,raw = share(rid)
    path = "/r/"+shared
    key = next(k for k,i in changes(json.loads(raw)) if i["resource"] == DB)
    def approve(actor,target,k):
        token = tokens[actor]
        csrf = hmac.new(token.encode(),("action/"+target).encode(),hashlib.sha256).hexdigest()
        form = urlencode(dict(csrf=csrf,verb="approve-change",change=k)).encode()
        return request(site,token,"/r/"+target+"/action",form,content_type="application/x-www-form-urlencoded")
    for actor in ("eve","alice"):
        assert approve(actor,shared,key)[0] == 403
    for index in range(2):
        status, page = approve("ben",shared,key)
        assert status == 200 and b"approved by ben" in page
        guard(page)
    site = Site(Team(store.path),URL)
    for actor in ("alice","ben"):
        status, page = request(site,tokens[actor],path)
        guard(page)
        assert status == 200 and all(v.encode() in page for v in (DB,revision,"approved by ben","match","partial"))
        assert request(site,tokens[actor],path+"/export") == (200,raw)
    assert request(site,tokens["eve"],path+"/export")[0] == 403
    status, ledger = request(site,tokens["ben"],path+"/approvals")
    assert status == 200 and len(json.loads(ledger)) == 1
    plan = inputs/"plan.json"
    plan.write_text(plan.read_text().replace('"allocated_storage":40','"allocated_storage":45'))
    changed = scan(inputs,*opts)
    replacement,_ = share(changed["run_id"])
    assert replacement != shared and approve("ben",replacement,key)[0] == 403
    assert request(site,tokens["ben"],"/r/"+replacement+"/approvals") == (200,b"[]")
    assert cli("prism","show",rid,"--json",code=2) == (work/"report.json").read_bytes()
    (work/"approved-export.json").write_bytes(raw)
    (work/"approvals.json").write_bytes(ledger)
    result = dict(offline=offline["run_id"],folder=rid,zip=zipped["run_id"],snapshot=revision,
                  shared=shared,changed=changed["run_id"],changed_snapshot=changed["project"]["revision"]["snapshot"],
                  changed_shared=replacement,decision=r["decision"],coverage=r["coverage"]["state"],
                  drift=database["drift"],approval=json.loads(ledger))
    (work/"observed.json").write_text(json.dumps(result,indent=2))
    access = work/"browser-access.json"
    access.touch(mode=0o600)
    access.write_text(json.dumps(tokens))
    for f in [*Path(os.environ["PRISM_HOME"]).rglob("*"),store.path,*work.glob("*.txt"),*work.glob("*.json")]:
        if f.is_file():
            guard(f.read_bytes())
    print("PASS installed CLI, folder/ZIP parity, 2 fresh AppTest sessions, privacy, two authorized reviewers, "
          "WSGI upload/export, approval restart and changed-plan isolation",rid,shared)


if __name__ == "__main__":
    if sys.argv[1] == "--app":
        app(sys.argv[2])
    else:
        run(Path(sys.argv[1]).resolve())
