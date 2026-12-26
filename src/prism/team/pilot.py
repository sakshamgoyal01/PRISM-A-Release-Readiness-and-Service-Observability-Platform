"""Project-scoped pilot register. Report revisions contain audit metadata, never receipt bodies."""
import hashlib
import json
import re
from datetime import timedelta
from uuid import uuid4

from prism import policy
from prism.infra.shared import changes
from .payload import encoded, identifier
from .store import Denied, transaction

SCHEMA = """
CREATE TABLE IF NOT EXISTS pilots(id TEXT PRIMARY KEY,w TEXT,p TEXT,workload TEXT,service_owner TEXT,
 platform_owner TEXT,reviewer TEXT,report TEXT REFERENCES reports,change_key TEXT,recovery TEXT REFERENCES recovery_reports,
 recovery_revision INTEGER,UNIQUE(w,p,workload),FOREIGN KEY(w,p) REFERENCES projects);
CREATE TABLE IF NOT EXISTS pilot_events(id TEXT PRIMARY KEY,pilot TEXT REFERENCES pilots,control TEXT,
 actor TEXT,role TEXT,observed TEXT,deadline TEXT,digest TEXT,metadata BLOB,body BLOB,expires TEXT);
CREATE TABLE IF NOT EXISTS pilot_requests(id TEXT PRIMARY KEY,pilot TEXT REFERENCES pilots,revision INTEGER,
 actor TEXT,parent TEXT,created TEXT,review BLOB,signature BLOB,UNIQUE(pilot,revision));
"""
EXERCISES = ("sharing","restore","rollback")
CONTROLS = ("approval","access","recovery",*EXERCISES)
CADENCE = 30
RETAIN = 1


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def role(db,w,p,actor):
    row=db.execute("SELECT role FROM members WHERE w=? AND p=? AND actor=?",(w,p,actor)).fetchone()
    return row[0] if row else None


class Pilot:
    def __init__(self,team):
        self.team=team
        with transaction(team.path) as db:
            db.executescript(SCHEMA)

    def register(self,token,w,p,workload,service_owner,platform_owner,reviewer,report,change,recovery,revision):
        identifier(workload)
        with transaction(self.team.path) as db:
            actor=self.team.access(db,token,w,p,("owner",))
            if actor!=platform_owner or role(db,w,p,reviewer)!="reviewer":
                raise Denied("A platform owner must register an independent project reviewer.")
            require(len({service_owner,platform_owner,reviewer})==3 and role(db,w,p,service_owner) in ("owner","uploader"),
                    "Select three distinct current project members.")
            shared,_=self.team.record(db,token,report)
            item=dict(changes(json.loads(shared["body"]))).get(change)
            require((shared["w"],shared["p"],shared["actor"])==(w,p,service_owner) and item and
                    item["approval"]=="pending" and item["approver"]==reviewer and
                    json.loads(shared["body"])["infrastructure"]["environment"]=="production",
                    "Select this project's production change, submitter and designated approver.")
            row=db.execute("SELECT v.body FROM recovery_revisions v JOIN recovery_reports r ON r.id=v.report "
                           "JOIN recovery_plans t ON t.id=r.plan WHERE v.report=? AND v.revision=? "
                           "AND t.w=? AND t.p=? AND t.workload=?",(recovery,revision,w,p,workload)).fetchone()
            require(row and json.loads(row[0])["reviewer"],"Select a reviewed recovery revision for this workload.")
            pid=uuid4().hex
            db.execute("INSERT INTO pilots VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                       (pid,w,p,workload,service_owner,platform_owner,reviewer,report,change,recovery,revision))
            return pid

    def select_change(self,token,pid,rid,key):
        with transaction(self.team.path) as db:
            p,actor=self.access(db,token,pid)
            if actor!=p["service_owner"] or role(db,p["w"],p["p"],actor) not in ("owner","uploader"):
                raise Denied("Submission requires the named service owner.")
            require(not db.execute("SELECT 1 FROM pilot_requests WHERE pilot=? AND review IS NULL",(pid,)).fetchone(),
                    "Finish the pending checkpoint before submitting a new revision.")
            shared,_=self.team.record(db,token,rid)
            old,_=self.team.record(db,token,p["report"])
            item=dict(changes(json.loads(shared["body"]))).get(key)
            previous=dict(changes(json.loads(old["body"])))[p["change_key"]]
            require((shared["w"],shared["p"],shared["actor"])==(p["w"],p["p"],actor) and item and
                    item["resource"]==previous["resource"] and item["approver"]==p["reviewer"] and
                    item["approval"]=="pending" and json.loads(shared["body"])["infrastructure"]["environment"]=="production",
                    "Select an exact production change for this workload and reviewer.")
            if (p["report"],p["change_key"])!=(rid,key):
                self.record(db,p,actor,"submission",dict(previous=p["report"],report=rid,change=key,
                                                         revision=json.loads(shared["body"])["snapshot"]))
                db.execute("UPDATE pilots SET report=?,change_key=? WHERE id=?",(rid,key,pid))

    def listing(self,token):
        with transaction(self.team.path) as db:
            actor=self.team.authenticate(db,token)
            return list(db.execute("SELECT t.* FROM pilots t JOIN members m USING(w,p) WHERE m.actor=? AND "
                                   "m.role IN ('owner','reviewer','uploader') ORDER BY w,p,workload",(actor,)))

    def access(self,db,token,pid):
        pilot=db.execute("SELECT * FROM pilots WHERE id=?",(pid,)).fetchone()
        if not pilot:
            raise Denied("Pilot unavailable.")
        actor=self.team.access(db,token,pilot["w"],pilot["p"])
        return dict(pilot),actor

    def authorize(self,db,pilot,actor,task):
        expected=pilot["reviewer" if task=="review" else "platform_owner"]
        needed="reviewer" if task=="review" else "owner"
        if expected!=actor or role(db,pilot["w"],pilot["p"],actor)!=needed:
            raise Denied("This operation requires the designated "+needed+".")

    def roster(self,db,pilot):
        rows=[dict(r) for r in db.execute("SELECT actor,role,expires AS credential_expires FROM members "
                "LEFT JOIN credential_expiry USING(actor) WHERE w=? AND p=? ORDER BY actor",(pilot["w"],pilot["p"]))]
        for member in rows:
            expires=member["credential_expires"]
            member["effective_access"]=member["role"]!="revoked" and (not expires or self.team.clock()<policy.utc(expires))
        return rows


    def record(self,db,pilot,actor,control,metadata,receipt=None):
        date=self.team.clock()
        raw=receipt
        key=uuid4().hex
        db.execute("INSERT INTO pilot_events VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                   (key,pilot["id"],control,actor,role(db,pilot["w"],pilot["p"],actor),date.isoformat(),
                    (date+timedelta(days=CADENCE)).isoformat(),digest(raw or encoded(metadata)),encoded(metadata),raw,
                    (date+timedelta(days=RETAIN)).isoformat() if raw else None))
        return key

    def attest(self,token,pid,control,outcome=None,artifact=None):
        with transaction(self.team.path) as db:
            pilot,actor=self.access(db,token,pid)
            if control=="access":
                self.authorize(db,pilot,actor,"review")
                return self.record(db,pilot,actor,control,{"roster":self.roster(db,pilot),"decision":"reviewed"})
            self.authorize(db,pilot,actor,"operate")
            require(control in EXERCISES and outcome in ("PASS","FAIL") and isinstance(artifact,str)
                    and len(artifact.encode())<=16384,"Choose an exercise, outcome and at most 16 KiB of JSON evidence.")
            parsed=json.loads(artifact,object_pairs_hook=policy.unique)
            require(isinstance(parsed,dict) and parsed,"Attach a nonempty exercise record.")
            raw=encoded(parsed)
            require(len(raw)<=16384,"Canonical evidence exceeds 16 KiB.")
            data=dict(control=control,outcome=outcome,artifact_sha256=digest(raw))
            return self.record(db,pilot,actor,control,data,raw)

    def waive(self,token,pid,control,expires,reason):
        with transaction(self.team.path) as db:
            pilot,actor=self.access(db,token,pid)
            self.authorize(db,pilot,actor,"review")
            require(control in EXERCISES and reason in ("scheduled-retest","temporary-provider-gap") and
                    policy.utc(expires)>self.team.clock(),"Use a future expiry and a supported exercise waiver.")
            selector="pilot:"+control
            waiver=dict(rule=selector,environment="production",fingerprint=pid+"."+control,
                        owner=actor,justification=reason,expires=policy.utc(expires).isoformat())
            doc=dict(format=1,version="pilot-1",environments={"production":{"rules":{selector:dict(version="1",effect="BLOCK")}}},
                     waivers=[waiver])
            self.record(db,pilot,actor,"exception."+control,policy.load(doc,"production",("pilot",)))

    def purge(self,db,pid=None):
        db.execute("PRAGMA secure_delete=ON")
        db.execute("UPDATE pilot_events SET body=NULL WHERE body IS NOT NULL AND expires<=? AND (? IS NULL OR pilot=?)",
                   (self.team.clock().isoformat(),pid,pid))

    def evidence(self,token,pid,key):
        with transaction(self.team.path) as db:
            self.access(db,token,pid)
            self.purge(db,pid)
            row=db.execute("SELECT body FROM pilot_events WHERE id=? AND pilot=? AND expires IS NOT NULL",(key,pid)).fetchone()
            if not row: raise Denied("Evidence unavailable.")
            return row[0]

    def register_view(self,db,p,at):
        self.purge(db,p["id"])
        latest={r["control"]:dict(r) for r in db.execute("SELECT * FROM pilot_events WHERE pilot=? ORDER BY rowid",(p["id"],))}
        shared=db.execute("SELECT body,actor,uploaded FROM reports WHERE id=?",(p["report"],)).fetchone()
        approval=db.execute("SELECT * FROM infra_approvals WHERE report=? AND change=?",(p["report"],p["change_key"])).fetchone()
        revision=json.loads(shared["body"])["snapshot"]
        valid=approval and approval["revision"]==revision and approval["actor"]==p["reviewer"]!=shared["actor"]
        recovery=json.loads(db.execute("SELECT body FROM recovery_revisions WHERE report=? AND revision=?",
                                      (p["recovery"],p["recovery_revision"])).fetchone()[0])
        open_actions=[dict(r) for r in db.execute("SELECT a.id,a.owner,a.report FROM recovery_actions a JOIN recovery_reports r "
                      "ON r.id=a.report JOIN recovery_plans t ON t.id=r.plan WHERE t.w=? AND t.p=? AND t.workload=? "
                      "AND a.resolved_by IS NULL ORDER BY a.id",(p["w"],p["p"],p["workload"]))]
        resolved=db.execute("SELECT resolved_by FROM recovery_actions WHERE report=?",(p["recovery"],)).fetchone()
        retest=None
        if resolved and resolved[0]:
            revision_row=db.execute("SELECT body FROM recovery_revisions WHERE report=? AND revision=2",(resolved[0],)).fetchone()
            retest=json.loads(revision_row[0]) if revision_row else None
        roster=self.roster(db,p)
        controls=[]
        for control in CONTROLS:
            event=latest.get(control)
            owner=p["service_owner"] if control in ("approval","recovery") else p["platform_owner"]
            c=dict(control=control,owner=owner,cadence_days=CADENCE,evidence=None,observed=None,deadline=None,
                   actor=None,role=None,underlying="MISSING",exception=None)
            if control=="approval":
                c.update(source="production approval ledger",evidence="/r/"+p["report"]+"/approvals",revision=revision,change=p["change_key"],submitter=shared["actor"],
                         underlying="PASS" if valid else "PENDING",actor=approval["actor"] if approval else None,
                         role="designated approver" if approval else None,observed=approval["approved_at"] if approval else None)
            elif control=="recovery":
                c.update(source="pinned recovery revision and corrective action ledger",evidence=f'/recovery/runs/{p["recovery"]}/{p["recovery_revision"]}.json',
                         underlying="OPEN_ACTION" if open_actions else "PASS" if recovery["handback"]=="return" or
                         (retest and retest["handback"]=="return") else "UNVERIFIED",
                         incident=recovery["incident"],retest=("/recovery/runs/"+retest["id"]+"/2.json") if retest else None,
                         actor=(retest or recovery)["reviewer"],role="recovery reviewer",observed=(retest or recovery)["reviewed_at"])
            elif event:
                meta=json.loads(event["metadata"])
                c.update(evidence=event["id"],observed=event["observed"],actor=event["actor"],role=event["role"],digest=event["digest"])
                if control=="access":
                    unchanged=meta["roster"]==roster and all(role(db,p["w"],p["p"],p[k]) in allowed for k,allowed in (
                        ("service_owner",("owner","uploader")),("platform_owner",("owner",)),("reviewer",("reviewer",))))
                    unchanged=unchanged and {p["service_owner"],p["platform_owner"],p["reviewer"]} <= {m["actor"] for m in roster if m["effective_access"]}
                    c.update(source="reviewed membership snapshot",underlying="PASS" if unchanged else "CHANGED",reviewed_roster=meta["roster"])
                else:
                    c.update(source="operator-attested exercise",underlying=meta["outcome"] if event["body"] else "EXPIRED",retained_until=event["expires"],
                             artifact_sha256=meta["artifact_sha256"])
            if c["observed"]:
                due=policy.utc(c["observed"])+timedelta(days=CADENCE)
                c["deadline"]=due.isoformat()
                if at<policy.utc(c["observed"]): c["underlying"]="FUTURE_EVIDENCE"
                elif at>=due: c["underlying"]="OVERDUE"
            c["outcome"]=c["underlying"]
            exception=latest.get("exception."+control)
            if exception:
                doc=json.loads(exception["metadata"])
                sample=dict(findings=[dict(check="pilot",rule=control,key=p["id"]+"."+control,priority="high")],
                            coverage=dict(state="complete"))
                policy.evaluate(sample,doc,"production",at)
                status=sample["policy"]["outcomes"][0]["waivers"][0]["status"]
                c["exception"]=dict(doc["waivers"][0],status=status)
                if status=="active" and c["underlying"]=="FAIL": c["outcome"]="WAIVED"
            controls.append(c)
        return dict(scope=p,controls=controls,access=roster,open_recovery_actions=open_actions,
                    decision="PASS" if all(c["outcome"] in ("PASS","WAIVED") for c in controls) else "BLOCK")

    def audit(self,token,pid):
        with transaction(self.team.path) as db:
            p,_=self.access(db,token,pid)
            view=self.register_view(db,p,self.team.clock())
            events=[dict(r) for r in db.execute("SELECT id,control,actor,role,observed,deadline,digest,expires,metadata FROM "
                                                "pilot_events WHERE pilot=? ORDER BY rowid",(pid,))]
            for event in events:
                event["metadata"]=json.loads(event["metadata"])
                event["availability"]=("metadata-only" if not event["expires"] else
                                       "expired" if self.team.clock()>=policy.utc(event["expires"]) else "retained")
            return dict(view,events=events)

    def view(self,token,pid):
        with transaction(self.team.path) as db:
            p,actor=self.access(db,token,pid)
            return self.register_view(db,p,self.team.clock()),actor,[dict(r) for r in db.execute(
                "SELECT id,revision,parent,created,review IS NOT NULL AS finished,signature IS NOT NULL AS signed "
                "FROM pilot_requests WHERE pilot=? ORDER BY revision DESC",(pid,))]

    def checkpoint(self,token,pid,key,parent):
        require(isinstance(key,str) and re.fullmatch("[a-f0-9]{32}",key),"Use the operation ID from the form.")
        with transaction(self.team.path) as db:
            p,actor=self.access(db,token,pid)
            self.authorize(db,p,actor,"operate")
            prior=db.execute("SELECT * FROM pilot_requests WHERE id=?",(key,)).fetchone()
            if prior:
                require((prior["pilot"],prior["actor"],prior["parent"])==(pid,actor,parent),"Operation ID already bound.")
                return key
            previous=db.execute("SELECT * FROM pilot_requests WHERE pilot=? ORDER BY revision DESC LIMIT 1",(pid,)).fetchone()
            require((previous is None and parent is None) or
                    (previous and previous["id"]==parent and previous["review"]),"Reopen the current pilot revision before starting a retest.")
            db.execute("INSERT INTO pilot_requests VALUES(?,?,?,?,?,?,NULL,NULL)",(key,pid,previous["revision"]+1 if previous else 1,
                       actor,parent,self.team.clock().isoformat()))
            return key

    def report(self,token,pid,key,verb=None,approved_digest=None,decision=None):
        with transaction(self.team.path) as db:
            p,actor=self.access(db,token,pid)
            row=db.execute("SELECT * FROM pilot_requests WHERE id=? AND pilot=?",(key,pid)).fetchone()
            if not row: raise Denied("Pilot report unavailable.")
            raw=row["review"]
            at=self.team.clock()
            if verb=="finish":
                self.authorize(db,p,actor,"operate")
                if raw is None:
                    doc=self.register_view(db,p,at)
                    raw=encoded(dict(doc,id=key,revision=row["revision"],parent=row["parent"],requested_by=row["actor"],
                                     requested_at=row["created"],evaluated_at=at.isoformat()))
                    db.execute("UPDATE pilot_requests SET review=? WHERE id=?",(raw,key))
            signature=json.loads(row["signature"]) if row["signature"] else None
            if verb=="sign":
                self.authorize(db,p,actor,"review")
                require(raw and approved_digest==digest(raw),"Sign the exact saved review digest.")
                require(decision in ("endorse","hold"),"Select a reviewer decision.")
                if signature:
                    require(signature["reviewer_decision"]==decision,"This revision is already signed.")
                if not signature:
                    doc=json.loads(raw)
                    latest=db.execute("SELECT max(revision) FROM pilot_requests WHERE pilot=?",(pid,)).fetchone()[0]
                    require(latest==row["revision"] and all(doc[k]==v for k,v in self.register_view(db,p,at).items()),
                            "Evidence or revision changed. Request a linked retest.")
                    signature=dict(actor=actor,role="reviewer",time=at.isoformat(),revision=row["revision"],scope=pid,
                                   reviewed_sha256=digest(raw),decision=doc["decision"],reviewer_decision=decision)
                    db.execute("UPDATE pilot_requests SET signature=? WHERE id=?",(encoded(signature),key))
            return dict(report=json.loads(raw) if raw else None,sha256=digest(raw) if raw else None,
                        signature=signature,operation=key,requested_by=row["actor"])
