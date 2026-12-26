"""Retest the reviewed 2,028-item image report on a disposable private copy."""
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from prism.ui.workspace import Workspace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"integration"))
from test_workspace import Browser


def run(source):
    original=source.read_bytes()
    report=json.loads(original)
    rid=report["run_id"]
    assert re.fullmatch("[0-9a-f]{32}",rid) and len(report["review_items"])==2028
    with tempfile.TemporaryDirectory() as work, patch.dict(os.environ,PRISM_HOME=work):
        dest=Path(work)/"runs"/rid/"report.json"
        dest.parent.mkdir(parents=True)
        shutil.copyfile(source,dest)
        app=Workspace(None,"http://127.0.0.1:8541")
        browser=Browser(app)
        browser.visit("/_open?key="+app.launch_key)
        path="/scans/"+rid
        query="check=containers.images&page=2"
        page=browser.visit(path+"?"+query)
        assert browser.status==200 and "16/16 targets complete" in page and "Discovery gaps: 17" in page
        number=int(re.search(r"<small>#(\d+)",page)[1])
        key=report["review_items"][number-1]["key"]
        updated=browser.visit(path,dict(verb="triage",status="accepted risk",key=key,view=query,note="synthetic-test"))
        assert f"<small>#{number} ·" in updated and "synthetic-test" in updated and "Page 2 of" in updated
        assert len(json.loads(browser.visit(path+"/findings.json?"+query)))==2028
        assert original==dest.read_bytes()==source.read_bytes()
        print("PASS 16/16 image targets, 17 discovery gaps, overall",report["coverage"]["state"])
        print("PASS",re.search(r"Page 2 of \d+",updated)[0],"; preserved filter and occurrence; 2,028 exported items; original unchanged")


if __name__=="__main__":
    run(Path(sys.argv[1]))
