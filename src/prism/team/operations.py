"""PR checkpoints, immutable checks and durable, explicitly requested reruns."""
import json
import os
from datetime import datetime, timezone
from uuid import uuid4

from .github import GitHub, ProviderRejected
from .provider import StandIn, sha
from .store import Denied, now, transaction, operation_lock
from .web import h

WRITERS = ("owner","reviewer")


def add_commands(commands):
    for name,fields in {"connect":"workspace project mode","disconnect":"workspace project","advance-fixture":"workspace project pr directory sha",
                        "lose-next-response":"workspace project"}.items():
        cmd=commands.add_parser(name)
        for field in fields.split():
            cmd.add_argument(field, type=int if field=="pr" else str)


def command(team,args):
    with operation_lock(team.path,"repository"):
        configure_repository(team,args)


def configure_repository(team,args):
    token=os.environ.get("PRISM_TEAM_TOKEN","")
    ops=Operations(team)
    w,p=args.workspace,args.project
    with transaction(team.path) as db:
        actor=team.access(db,token,w,p,("owner",))
        repo=db.execute("SELECT repo FROM projects WHERE w=? AND p=?",(w,p)).fetchone()[0]
        current=db.execute("SELECT * FROM connections WHERE w=? AND p=?",(w,p)).fetchone()
    if args.cmd=="connect":
        if args.mode not in ("stand-in","github"):
            raise ValueError("Select stand-in or github.")
        github=GitHub(repo) if args.mode=="github" else None
        binding=(args.mode, github.repository_id if github else None, github.app_id if github else None)
        if current and tuple(current[k] for k in ("mode","repository_id","app_id"))!=binding:
            raise ValueError("This project already has a different repository connection.")
        with transaction(team.path) as db:
            team.access(db,token,w,p,("owner",))
            db.execute("INSERT INTO connections VALUES(?,?,?,?,?,?,?,1) ON CONFLICT(w,p) DO UPDATE SET "
                       "owner=excluded.owner,enabled=1",(w,p,repo,actor,*binding))
    elif args.cmd=="disconnect":
        with transaction(team.path) as db:
            team.access(db,token,w,p,("owner",))
            db.execute("UPDATE connections SET enabled=0 WHERE w=? AND p=?",(w,p))
    else:
        if not current or current["mode"]!="stand-in" or not current["enabled"]:
            raise Denied("Fixture controls require a stand-in connection.")
        provider=ops.provider(current)
        if args.cmd=="advance-fixture":
            provider.advance(args.pr,args.directory,args.sha)
        else:
            with transaction(provider.path) as fixture:
                fixture.execute("INSERT OR IGNORE INTO faults VALUES(?)",(repo,))


def number(value):
    result=int(value)
    if not 0<result<2**63:
        raise ValueError("Expected a positive provider identifier.")
    return result


class Operations:
    def __init__(self,team):
        self.team=team
        with transaction(team.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS workflows(w TEXT,p TEXT,pr INTEGER,sha TEXT,run INTEGER,"
                       "attempt INTEGER,body TEXT,PRIMARY KEY(w,p,pr,sha,run,attempt))")

    def provider(self,c):
        if not c or not c["enabled"]:
            raise ValueError("No owner-authorized connection.")
        if c["mode"]=="stand-in":
            return StandIn(str(self.team.path)+".provider",c["repo"])
        provider = GitHub(c["repo"])
        if (provider.repository_id, provider.app_id) != (c["repository_id"], c["app_id"]):
            raise Denied("Repository connection identity changed.")
        return provider

    def load_provider(self,token,rid,roles):
        with transaction(self.team.path) as db:
            r,_=self.team.record(db,token,rid,roles)
            c=db.execute("SELECT * FROM connections WHERE w=? AND p=?",(r["w"],r["p"])).fetchone()
        return self.provider(c)

    def poll(self,token,rid,roles,provider,pr):
        head=sha(provider.poll(pr))
        workflows=provider.workflows(pr,head)
        with transaction(self.team.path) as db:
            r,_=self.team.record(db,token,rid,roles)
            w,p=r["w"],r["p"]
            db.execute("INSERT INTO heads VALUES(?,?,?,?,?) ON CONFLICT(w,p,pr) DO UPDATE SET sha=excluded.sha,"
                       "polled=excluded.polled",(w,p,pr,head,now()))
            for flow in workflows:
                if flow["sha"]!=head:
                    raise ValueError("Provider returned a different workflow head.")
                db.execute("INSERT OR REPLACE INTO workflows VALUES(?,?,?,?,?,?,?)",
                           (w,p,pr,head,flow["run"],flow["attempt"],json.dumps(flow)))
        return head,workflows

    def action(self,token,rid,form):
        with operation_lock(self.team.path,"repository"):
            return self.locked_action(token,rid,form)

    def locked_action(self,token,rid,form):
        verb=form["verb"]
        if verb=="poll":
            roles=("owner","reviewer","uploader")
            provider=self.load_provider(token,rid,roles)
            return self.poll(token,rid,roles,provider,number(form["pr"]))[0]
        if verb=="publish":
            return self.publish(token,rid,number(form["pr"]),sha(form["head"]),form["delivery"])
        if verb=="rerun":
            return self.rerun(token,rid,number(form["pr"]),sha(form["head"]),number(form["run"]),number(form["attempt"]))
        if verb=="reconcile":
            return self.reconcile(token,rid,form["kind"],form["key"])
        raise ValueError("Unknown action.")

    def publish(self,token,rid,pr,expected,delivery):
        from .payload import identifier
        identifier(delivery)
        roles=("owner","uploader")
        provider=self.load_provider(token,rid,roles)
        head,_=self.poll(token,rid,roles,provider,pr)
        proof=provider.proof(pr,head) if head==expected else None
        with transaction(self.team.path) as db:
            r,_=self.team.record(db,token,rid,("owner","uploader"))
            d=json.loads(r["body"])
            w,p=r["w"],r["p"]
            old=db.execute("SELECT * FROM deliveries WHERE w=? AND p=? AND delivery=?",(w,p,delivery)).fetchone()
            if old and (old["report"],old["pr"],old["sha"])!=(rid,pr,expected):
                raise ValueError("Delivery ID already bound to another decision.")
            db.execute("INSERT OR IGNORE INTO deliveries VALUES(?,?,?,?,?,?)",(w,p,delivery,rid,pr,expected))
            prior=db.execute("SELECT * FROM checks WHERE report=? AND pr=? AND sha=?",(rid,pr,expected)).fetchone()
            if prior:
                return prior["id"]
            if head!=expected:
                return "superseded"
            if not d["tree_proof"] or d["revision"] not in (None,head) or proof!=d["tree_proof"]:
                raise ValueError("Scanned contents cannot be established for this PR head.")
            created=datetime.fromisoformat(d["created"]).astimezone(timezone.utc).isoformat(timespec="microseconds")
            newest=db.execute("SELECT max(c.created) FROM checks c JOIN reports r ON r.id=c.report WHERE r.w=? "
                              "AND r.p=? AND c.pr=? AND c.sha=? AND c.state IN ('published','pending')",
                              (w,p,pr,head)).fetchone()[0]
            key=uuid4().hex
            state="superseded" if newest and newest>=created else "pending"
            db.execute("INSERT INTO checks VALUES(?,?,?,?,?,?,?,?)",(key,rid,pr,head,state,None,d["rationale"],created))
        if state=="pending":
            self.dispatch(token,rid,"check",key)
        return key

    def rerun(self,token,rid,pr,expected,run,attempt):
        with transaction(self.team.path) as db:
            r,actor=self.team.record(db,token,rid,WRITERS)
            w,p=r["w"],r["p"]
            if not db.execute("SELECT 1 FROM checks WHERE report=? AND sha=? AND pr=? AND state='published'",
                              (rid,expected,pr)).fetchone():
                raise Denied("Select a published report for the failed workflow.")
            prior=db.execute("SELECT * FROM reruns WHERE w=? AND p=? AND run=? AND attempt=?",
                             (w,p,run,attempt)).fetchone()
            if prior:
                if (prior["pr"],prior["sha"])!=(pr,expected):
                    raise Denied("Target unavailable.")
                return prior["id"]
        provider=self.load_provider(token,rid,WRITERS)
        head,flows=self.poll(token,rid,WRITERS,provider,pr)
        self.require_failed(expected,run,attempt,head,flows)
        with transaction(self.team.path) as db:
            self.team.record(db,token,rid,WRITERS)
            key=uuid4().hex
            db.execute("INSERT INTO reruns VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (key,w,p,rid,actor,pr,head,run,attempt,now(),"pending",None,None))
        self.dispatch(token,rid,"rerun",key)
        return key

    @staticmethod
    def require_failed(expected,run,attempt,head,flows):
        if head!=expected or not any(f["run"]==run and f["attempt"]==attempt and f["status"]=="failure" for f in flows):
            raise ValueError("The selected failed workflow attempt is no longer current.")

    def task(self,db,token,rid,kind,key):
        if kind not in ("check","rerun"):
            raise ValueError("Unknown operation.")
        roles=WRITERS if kind=="rerun" else ("owner","uploader")
        r,_=self.team.record(db,token,rid,roles)
        table="checks" if kind=="check" else "reruns"
        row=db.execute(f"SELECT * FROM {table} WHERE id=? AND report=?",(key,rid)).fetchone()
        if not row:
            raise Denied("Operation unavailable.")
        return r,dict(row),roles

    def dispatch(self,token,rid,kind,key):
        # Only the creator of a committed intent can enter this path. Other callers may reconcile only.
        with transaction(self.team.path) as db:
            r,t,roles=self.task(db,token,rid,kind,key)
            if t["state"]!="pending":
                return
        provider=self.load_provider(token,rid,roles)
        head,flows=self.poll(token,rid,roles,provider,t["pr"])
        confirmed=provider.poll(t["pr"])
        with transaction(self.team.path) as db:
            self.team.record(db,token,rid,roles)
            if kind=="rerun":
                try:
                    self.require_failed(t["sha"],t["run"],t["attempt"],head,flows)
                except ValueError:
                    db.execute("UPDATE reruns SET state='stale' WHERE id=?",(key,))
                    return
            elif head!=t["sha"] or db.execute(
                    "SELECT 1 FROM checks c JOIN reports r ON r.id=c.report WHERE r.w=? AND r.p=? AND c.pr=? "
                    "AND c.sha=? AND c.created>? AND c.state IN ('published','pending')",
                    (r["w"],r["p"],t["pr"],head,t["created"])).fetchone():
                db.execute("UPDATE checks SET state='superseded' WHERE id=?",(key,))
                return
            if confirmed != head:
                table = "reruns" if kind=="rerun" else "checks"
                db.execute(f"UPDATE {table} SET state='stale' WHERE id=?", (key,))
                return
        try:
            if kind=="rerun":
                result=provider.rerun(t["pr"],head,t["run"],t["attempt"],key)
            else:
                result=provider.publish(t["pr"],head,key,json.loads(r["body"])["decision"],t["summary"])
        except ProviderRejected as e:
            table = "reruns" if kind=="rerun" else "checks"
            with transaction(self.team.path) as db:
                db.execute(f"UPDATE {table} SET state=? WHERE id=?", (str(e),key))
            return
        except (OSError,ValueError):
            return  # An ambiguous response is reconciled from provider history.
        with transaction(self.team.path) as db:
            if kind=="rerun" and result is None:
                db.execute("UPDATE reruns SET state='acknowledged' WHERE id=?", (key,))
            self.finish(db,kind,key,result)

    def finish(self,db,kind,key,result):
        if not result:
            return
        if kind=="check":
            db.execute("UPDATE checks SET state='published',provider_id=? WHERE id=?",(result["id"],key))
        else:
            state="attempt observed" if result.get("observed") else "accepted"
            db.execute("UPDATE reruns SET state=?,next_attempt=?,receipt=? WHERE id=?",
                       (state,result["attempt"],result["id"],key))

    def reconcile(self,token,rid,kind,key):
        with transaction(self.team.path) as db:
            r,t,roles=self.task(db,token,rid,kind,key)
        provider=self.load_provider(token,rid,roles)
        if t["state"] in ("pending","acknowledged"):
            result=provider.history(kind,key,t["sha"],t.get("run"),t.get("attempt"))
            with transaction(self.team.path) as db:
                self.finish(db,kind,key,result)
        self.poll(token,rid,roles,provider,t["pr"])
        return key

    def render(self,token,rid,csrf):
        with transaction(self.team.path) as db:
            r,actor=self.team.record(db,token,rid)
            params=(r["w"],r["p"])
            connection=db.execute("SELECT * FROM connections WHERE w=? AND p=?",params).fetchone()
            if not connection:
                return ""
            role=db.execute("SELECT role FROM members WHERE w=? AND p=? AND actor=?",(*params,actor)).fetchone()[0]
            heads=list(db.execute("SELECT * FROM heads WHERE w=? AND p=? ORDER BY pr",params))
            checks=list(db.execute("SELECT c.* FROM checks c JOIN reports r ON r.id=c.report WHERE r.w=? AND r.p=? "
                                   "ORDER BY c.created DESC",params))
            runs=list(db.execute("SELECT * FROM workflows WHERE w=? AND p=? ORDER BY run,attempt",params))
            audits=list(db.execute("SELECT * FROM reruns WHERE w=? AND p=? ORDER BY requested",params))

        def form(label,inputs="",**values):
            values["csrf"]=csrf
            fields="".join(f'<input type="hidden" name="{h(k)}" value="{h(v)}">' for k,v in values.items())
            return f'<form method="post" action="/r/{rid}/action">{fields}{inputs}<button>{h(label)}</button></form>'

        out=[f'<section><h2>Pull requests</h2><p>{h(connection["repo"])} · {h(connection["mode"])} · '
             f'connected by {h(connection["owner"])}</p>',
             form("Refresh PR",'<label>PR number <input required type="number" min="1" name="pr"></label>',verb="poll")
             if connection["enabled"] else "<p>Connection disabled. Showing the last recorded provider state.</p>"]
        for pr in heads:
            current=next((c for c in checks if c["pr"]==pr["pr"] and c["sha"]==pr["sha"] and c["state"]=="published"),None)
            out.append(f'<h3>PR #{pr["pr"]}</h3><p>Head <code>{h(pr["sha"])}</code> as of {h(pr["polled"])}. '
                       f'Current check {h(current["provider_id"] if current else "awaiting decision")}.</p>')
            if connection["enabled"] and role in ("owner","uploader"):
                out.append(form("Publish this report for this head",verb="publish",head=pr["sha"],pr=pr["pr"],
                                delivery=f"page-{rid}-{pr['pr']}-{pr['sha'][:12]}"))
        out.append("</section><section><h2>Check history</h2>")
        for c in checks:
            last_head = next((row["sha"] for row in heads if row["pr"] == c["pr"]), None)
            scope = "last polled head" if last_head == c["sha"] else "superseded head"
            source = "This report" if c["report"] == rid else "Shared report"
            out.append(f'<p>{source} · PR #{c["pr"]} · {scope} <code>{h(c["sha"])}</code> · {h(c["state"])} · check {h(c["provider_id"])} '
                       f'· <a href="/r/{h(c["report"])}">{h(c["report"])}</a><br>{h(c["summary"])}</p>')
            if connection["enabled"] and c["report"]==rid and c["state"]=="pending" and role in ("owner","uploader"):
                out.append(form("Reconcile check",verb="reconcile",kind="check",key=c["id"]))
        out.append("</section><section><h2>Workflow attempts</h2>")
        for row in runs:
            f=json.loads(row["body"])
            out.append(f'<p>{h(f["workflow"])} · run {f["run"]} · attempt {f["attempt"]} · {h(f["status"])}'
                       f'<br><code>{h(row["sha"])}</code></p>')
            for j in f["jobs"]:
                out.append(f'<p>Job {h(j["name"])} ({j["id"]}) · failed steps: '+
                           ", ".join(f'{s["number"]}. {h(s["name"])}' for s in j["failed_steps"])+"</p>")
            if (connection["enabled"] and role in WRITERS and f["status"]=="failure" and
                    any(pr["pr"]==row["pr"] and pr["sha"]==row["sha"] for pr in heads) and
                    any(c["report"]==rid and c["sha"]==row["sha"] and c["pr"]==row["pr"] and
                        c["state"]=="published" for c in checks) and not any(
                            a["run"]==f["run"] and a["attempt"]==f["attempt"] for a in audits)):
                out.append(form(f'Rerun failed jobs for run {f["run"]}, attempt {f["attempt"]}',verb="rerun",
                                head=row["sha"],pr=row["pr"],run=f["run"],attempt=f["attempt"]))
        out.append("</section><section><h2>Rerun audit</h2>")
        for a in audits:
            out.append(f'<p>{h(a["actor"])} · {h(a["requested"])} · PR #{a["pr"]} · {h(a["sha"])} · '
                       f'run {a["run"]}, attempt {a["attempt"]} · {h(a["state"])} · '
                       f'provider execution {h(a["receipt"] or "awaiting confirmation")}</p>')
            if connection["enabled"] and a["report"]==rid and a["state"] in ("pending","acknowledged") and role in WRITERS:
                out.append(form("Reconcile provider history",verb="reconcile",kind="rerun",key=a["id"]))
        return "".join(out)+"</section>"
