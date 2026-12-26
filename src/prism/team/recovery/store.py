"""Immutable approved plans, restore records and separately linked corrective actions."""
import json
from datetime import date
from uuid import uuid4

from .orders import check, digest, encoded, restore, validate_dataset
from ..monitoring import utc
from ..payload import identifier
from ..store import Denied, now, transaction

SCHEMA="""
CREATE TABLE IF NOT EXISTS recovery_plans(
 id TEXT PRIMARY KEY,w TEXT,p TEXT,workload TEXT,version INTEGER,body BLOB,dataset BLOB,
 created TEXT,approved TEXT,UNIQUE(w,p,workload,version),FOREIGN KEY(w,p) REFERENCES projects(w,p));
CREATE TABLE IF NOT EXISTS recovery_reports(id TEXT PRIMARY KEY,plan TEXT REFERENCES recovery_plans(id),
 incident TEXT REFERENCES incidents(id),parent_action TEXT REFERENCES recovery_actions(id));
CREATE TABLE IF NOT EXISTS recovery_revisions(report TEXT REFERENCES recovery_reports(id),revision INTEGER,body BLOB,
 PRIMARY KEY(report,revision));
CREATE TABLE IF NOT EXISTS recovery_actions(id TEXT PRIMARY KEY,report TEXT UNIQUE REFERENCES recovery_reports(id),
 owner TEXT,goals TEXT,resolved_by TEXT REFERENCES recovery_reports(id));
"""


def member(db,w,p,actor):
    row=db.execute("SELECT role FROM members WHERE w=? AND p=? AND actor=?",(w,p,identifier(actor))).fetchone()
    check(row and row[0] in ("owner","reviewer","uploader"),"Named actor needs current project membership.")


def validate_plan(plan):
    fields={"workload","version","owner","approver","operators","dependencies","restore_order","rto_minutes",
            "rpo_minutes","validation_steps","handback_criteria","review_date"}
    check(isinstance(plan,dict) and set(plan)==fields,"Invalid plan fields.")
    for k in ("workload","owner","approver"):
        identifier(plan[k])
    check(type(plan["version"]) is int and 1<=plan["version"]<=2**31,"Expected a positive integer plan version.")
    operators=plan["operators"]
    check(isinstance(operators,list) and 1<=len(operators)<=100 and all(identifier(a) for a in operators)
          and len(set(operators))==len(operators),"Invalid operator list.")
    check(plan["dependencies"]==["orders-db","orders-api"] and plan["restore_order"]==plan["dependencies"]
          and plan["validation_steps"]==["validate-committed-prefix","read-expected-order"],
          "This adapter restores orders-db then orders-api and validates the prefix and expected order.")
    check(isinstance(plan["handback_criteria"],str) and 0<len(plan["handback_criteria"].strip())<=500,
          "Describe the handback criteria in at most 500 characters.")
    check(isinstance(plan["review_date"],str),"Review date must be an ISO date.")
    date.fromisoformat(plan["review_date"])
    for k in ("rto_minutes","rpo_minutes"):
        check(type(plan[k]) is int and 0<=plan[k]<=525600,"Targets must be whole minutes from 0 to 525600.")


class Recovery:
    def __init__(self,team):
        self.team=team
        with transaction(team.path) as db:
            db.executescript(SCHEMA)

    def register(self,token,w,p,plan,data):
        with transaction(self.team.path) as db:
            actor=self.team.access(db,token,w,p,("owner",))
            validate_plan(plan)
            validate_dataset(data)
            if actor!=plan["owner"]:
                raise Denied("Only the named project owner can register this plan.")
            for person in [plan["approver"],*plan["operators"]]:
                member(db,w,p,person)
            approver=db.execute("SELECT role FROM members WHERE w=? AND p=? AND actor=?",(w,p,plan["approver"])).fetchone()
            check(approver[0] in ("owner","reviewer"),"The approver needs the project owner or reviewer role.")
            latest=db.execute("SELECT MAX(version) FROM recovery_plans WHERE w=? AND p=? AND workload=?",
                              (w,p,plan["workload"])).fetchone()[0]
            check(plan["version"]>(latest or 0),"Register a new, higher plan version.")
            pid=uuid4().hex
            db.execute("INSERT INTO recovery_plans VALUES(?,?,?,?,?,?,?,?,NULL)",
                       (pid,w,p,plan["workload"],plan["version"],encoded(plan),encoded(data),now()))
            return pid

    def plan(self,db,token,pid,roles=("owner","reviewer","uploader")):
        row=db.execute("SELECT * FROM recovery_plans WHERE id=?",(pid,)).fetchone()
        if not row:
            raise Denied("Recovery plan unavailable.")
        actor=self.team.access(db,token,row["w"],row["p"],roles)
        return row,json.loads(row["body"]),actor

    def approve(self,token,pid):
        with transaction(self.team.path) as db:
            _,plan,actor=self.plan(db,token,pid,("owner","reviewer"))
            if actor!=plan["approver"]:
                raise Denied("Approval requires the named plan approver.")
            db.execute("UPDATE recovery_plans SET approved=? WHERE id=? AND approved IS NULL",(now(),pid))

    def list_plans(self,token):
        with transaction(self.team.path) as db:
            actor=self.team.authenticate(db,token)
            return [dict(r) for r in db.execute("SELECT id,w,p,workload,version,approved FROM recovery_plans JOIN members "
                  "USING(w,p) WHERE actor=? AND role IN ('owner','reviewer','uploader') ORDER BY w,p,workload,version DESC",(actor,))]

    def plan_view(self,token,pid):
        with transaction(self.team.path) as db:
            row,plan,actor=self.plan(db,token,pid)
            reports=db.execute("SELECT id FROM recovery_reports WHERE plan=? ORDER BY rowid DESC",(pid,))
            role=db.execute("SELECT role FROM members WHERE w=? AND p=? AND actor=?",(row["w"],row["p"],actor)).fetchone()[0]
            return plan,actor,role,row["approved"],list(json.loads(row["dataset"])["backups"]),[r[0] for r in reports]

    def report(self,db,token,rid,revision=None,roles=("owner","reviewer","uploader")):
        row=db.execute("SELECT plan FROM recovery_reports WHERE id=?",(rid,)).fetchone()
        if not row:
            raise Denied("Recovery report unavailable.")
        _,_,actor=self.plan(db,token,row[0],roles)
        row=db.execute("SELECT body FROM recovery_revisions WHERE report=? AND (? IS NULL OR revision=?) "
                       "ORDER BY revision DESC LIMIT 1",(rid,revision,revision)).fetchone()
        check(row,"Unknown report revision.")
        return json.loads(row[0]),actor

    def start(self,token,pid,kind,backup,boundary,available,validate=True,incident=None,action=None):
        with transaction(self.team.path) as db:
            row,plan,actor=self.plan(db,token,pid)
            if not row["approved"] or actor not in plan["operators"]:
                raise Denied("This operation requires an approved plan and a named operator.")
            check(kind in ("drill","incident") and bool(incident)==(kind=="incident"),"Select the run type and matching incident.")
            if incident:
                inc=db.execute("SELECT id FROM incidents WHERE id=? AND w=? AND p=?",(incident,row["w"],row["p"])).fetchone()
                if not inc:
                    raise Denied("Incident unavailable in this project.")
            if action:
                source=db.execute("SELECT * FROM recovery_actions WHERE id=?",(action,)).fetchone()
                if not source:
                    raise Denied("Corrective action unavailable.")
                original,_=self.report(db,token,source["report"])
                check(kind=="drill" and original["plan_id"]==pid and not source["resolved_by"]
                      and utc(boundary)==utc(original["simulated"]["interrupted_at"]),"Retest requires the original plan, boundary and open action.")
            data=json.loads(row["dataset"])
            r=restore(data,backup,plan,boundary,available,validate)
            rid=uuid4().hex
            r.update(format=1,id=rid,revision=1,workspace=row["w"],project=row["p"],type=kind,incident=incident,
                     plan_id=pid,plan=plan,plan_sha256=digest(plan),plan_approved_at=row["approved"],dataset_sha256=digest(data),
                     operator=actor,reviewer=None,reviewed_at=None,handback="pending",corrective_action=None,retest_of=action)
            db.execute("INSERT INTO recovery_reports VALUES(?,?,?,?)",(rid,pid,incident,action))
            db.execute("INSERT INTO recovery_revisions VALUES(?,?,?)",(rid,1,encoded(r)))
            return rid

    def review(self,token,rid,handback,owner):
        with transaction(self.team.path) as db:
            r,actor=self.report(db,token,rid,roles=("owner","reviewer"))
            check(r["revision"]==1,"Report is already reviewed. Open the saved revision.")
            check(handback in ("hold","return"),"Select hold or return.")
            outcomes={k:r[k]["outcome"] for k in ("rto","rpo")}
            check(handback!="return" or all(v=="PASS" for v in outcomes.values()),
                  "Return requires application validation and both objectives to pass.")
            missed=[k for k,v in outcomes.items() if v=="MISS"]
            if missed:
                member(db,r["workspace"],r["project"],owner)
                aid=uuid4().hex
                db.execute("INSERT INTO recovery_actions VALUES(?,?,?,?,NULL)",(aid,rid,owner,json.dumps(missed)))
                r["corrective_action"]=dict(id=aid,owner=owner,objectives=missed)
            r.update(revision=2,reviewer=actor,reviewed_at=now(),handback=handback)
            db.execute("INSERT INTO recovery_revisions VALUES(?,?,?)",(rid,2,encoded(r)))
            if r["retest_of"] and handback=="return":
                db.execute("UPDATE recovery_actions SET resolved_by=? WHERE id=? AND resolved_by IS NULL",(rid,r["retest_of"]))

    def read(self,token,rid,revision=None):
        with transaction(self.team.path) as db:
            r,_=self.report(db,token,rid,revision)
            return r

    def original(self,token,rid):
        with transaction(self.team.path) as db:
            report,_=self.report(db,token,rid)
            original=db.execute("SELECT report FROM recovery_actions WHERE id=?",(report["retest_of"],)).fetchone()[0]
            self.report(db,token,original)
            return original

    def links(self,token,rid):
        with transaction(self.team.path) as db:
            self.report(db,token,rid)
            return [dict(row) for row in db.execute("SELECT a.id,a.resolved_by,r.id AS retest FROM recovery_actions a "
              "LEFT JOIN recovery_reports r ON r.parent_action=a.id WHERE a.report=? ORDER BY r.rowid",(rid,))]
