"""GitHub.com App installation, supplied by the operator for exactly one repository."""
import base64
import hashlib
import json
import os
from urllib.request import Request, ProxyHandler, build_opener
from urllib.error import HTTPError, URLError

from .client import NoRedirect
from .provider import inventory_digest, sha


class ProviderRejected(ValueError):
    """GitHub explicitly rejected the mutation."""


class GitHub:
    def __init__(self, repo):
        self.repo = repo
        self.app_id = int(os.environ.get("PRISM_GITHUB_APP_ID") or 0)
        if self.app_id <= 0:
            raise ValueError("Configure the authorized GitHub App ID.")
        self.token = os.environ.get("PRISM_GITHUB_INSTALLATION_TOKEN")
        if not self.token:
            raise ValueError("Repository installation token unavailable.")
        scope = self.api("/installation/repositories?per_page=2")
        if scope["total_count"] != 1 or [r["full_name"] for r in scope["repositories"]] != [repo]:
            raise ValueError("Installation must be restricted to the selected repository.")

        self.repository_id = int(scope["repositories"][0]["id"])

    def api(self,path,data=None):
        req = Request("https://api.github.com"+path,data=json.dumps(data).encode() if data is not None else None,
                      headers={"Authorization":"Bearer "+self.token,"Accept":"application/vnd.github+json",
                               "X-GitHub-Api-Version":"2022-11-28","User-Agent":"PRISM-team",
                               "Content-Type":"application/json"})
        try:
            with build_opener(ProxyHandler({}),NoRedirect()).open(req,timeout=12) as resp:
                raw = resp.read(20_000_001)
                if len(raw)>20_000_000:
                    raise ValueError("Provider response exceeds limit.")
                return json.loads(raw) if raw else {}
        except HTTPError as e:
            if data is not None and e.code in (401,403,404,422,429):
                raise ProviderRejected(f"GitHub declined the request (HTTP {e.code}).") from None
            raise ValueError(f"GitHub returned HTTP {e.code}.") from None
        except URLError:
            raise OSError("GitHub connection unavailable.") from None

    def get(self,path,data=None):
        return self.api("/repos/"+self.repo+path,data)

    def poll(self,pr):
        pull = self.get(f"/pulls/{pr}")
        if (pull["state"] != "open" or (pull["head"]["repo"] or {}).get("full_name") != self.repo
                or pull["base"]["repo"]["full_name"] != self.repo):
            raise ValueError("Require an open same-repository pull request.")
        return sha(pull["head"]["sha"])

    def proof(self,pr,head):
        commit = self.get("/git/commits/"+sha(head))
        tree = self.get("/git/trees/"+sha(commit["tree"]["sha"])+"?recursive=1")
        if tree["truncated"] or len(tree["tree"])>500:
            raise ValueError("Git tree exceeds proof scope.")
        files = []
        total = 0
        for entry in tree["tree"]:
            if entry["type"]=="tree":
                continue
            total += entry["size"]
            if total > 32_000_000 or entry["mode"] not in ("100644","100755") or entry["size"]>8_000_000:
                raise ValueError("Git object outside proof scope.")
            blob=self.get("/git/blobs/"+sha(entry["sha"]))
            content=base64.b64decode(blob["content"])
            if blob["encoding"]!="base64" or len(content)!=entry["size"]:
                raise ValueError("Incomplete blob.")
            files.append((entry["path"],hashlib.sha256(content).hexdigest(),entry["mode"]))
        return inventory_digest(files)

    def workflows(self,pr,head):
        page=self.get("/actions/runs?event=pull_request&head_sha="+sha(head)+"&per_page=100")
        if page["total_count"]>100:
            raise ValueError("Too many workflow runs to establish coverage.")
        out=[]
        for run in page["workflow_runs"]:
            if run["head_sha"]!=head or not any(p["number"]==pr for p in run["pull_requests"]):
                continue
            rid,n=int(run["id"]),int(run["run_attempt"])
            jobs=self.get(f"/actions/runs/{rid}/attempts/{n}/jobs?per_page=100")
            if jobs["total_count"]>100:
                raise ValueError("Too many jobs for this attempt.")
            out.append(dict(run=rid,attempt=n,sha=head,workflow=run["name"],status=run["conclusion"] or run["status"],
                            jobs=[dict(id=j["id"],name=j["name"],failed_steps=[dict(number=s["number"],name=s["name"])
                                for s in j.get("steps",[]) if s["conclusion"]=="failure"]) for j in jobs["jobs"]]))
        return out

    def publish(self,pr,head,key,decision,summary):
        conclusion={"BLOCK":"failure","INCOMPLETE":"action_required","REVIEW":"action_required","PASS":"success"}
        check=self.get("/check-runs",dict(name="PRISM release review",head_sha=head,external_id=key,
                       status="completed",conclusion=conclusion[decision],output=dict(title=decision,summary=summary)))
        if check["head_sha"]!=head or check["app"]["id"] != self.app_id:
            raise ValueError("Unexpected check revision.")
        return dict(id=str(check["id"]),head_sha=head)

    def rerun(self,pr,head,run,attempt,key):
        self.get(f"/actions/runs/{run}/rerun-failed-jobs",{})
        return None  # GitHub acknowledges dispatch before exposing the new attempt.

    def history(self,verb,correlation,head,run=None,attempt=None):
        if verb=="check":
            checks=self.get("/commits/"+sha(head)+"/check-runs?filter=all&per_page=100")
            for check in checks["check_runs"]:
                if check["external_id"]==correlation and check["head_sha"]==head and check["app"]["id"] == self.app_id:
                    return dict(id=str(check["id"]),head_sha=head)
        else:
            row=self.get(f"/actions/runs/{run}")
            if row["head_sha"]==head and row["run_attempt"]>attempt:
                # GitHub exposes no caller idempotency key. Record observation without attributing causality.
                return dict(id=f"{run}/{attempt+1}",attempt=attempt+1,observed=True)
        return None
