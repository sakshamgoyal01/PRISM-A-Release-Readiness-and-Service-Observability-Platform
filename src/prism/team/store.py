"""Team database, private to the server OS account. Membership grants are project-specific."""
import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from prism.policy import utc
from . import payload

SCHEMA = """
CREATE TABLE IF NOT EXISTS people(actor TEXT PRIMARY KEY, credential TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS credential_expiry(actor TEXT PRIMARY KEY REFERENCES people(actor),expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS projects(w TEXT,p TEXT,repo TEXT NOT NULL,PRIMARY KEY(w,p));
CREATE TABLE IF NOT EXISTS members(w TEXT,p TEXT,actor TEXT,role TEXT NOT NULL,PRIMARY KEY(w,p,actor),
 FOREIGN KEY(w,p) REFERENCES projects(w,p),FOREIGN KEY(actor) REFERENCES people(actor));
CREATE TABLE IF NOT EXISTS mappings(w TEXT,p TEXT,actor TEXT,local TEXT,PRIMARY KEY(w,p,actor,local),
 FOREIGN KEY(w,p,actor) REFERENCES members(w,p,actor));
CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY,w TEXT,p TEXT,actor TEXT,source TEXT,uploaded TEXT,body BLOB,
 UNIQUE(w,p,actor,source),FOREIGN KEY(w,p,actor) REFERENCES members(w,p,actor));
CREATE TABLE IF NOT EXISTS finding_handoffs(report TEXT REFERENCES reports(id),receipt TEXT,body BLOB,
 PRIMARY KEY(report,receipt));
CREATE TABLE IF NOT EXISTS infra_approvals(report TEXT,change TEXT,revision TEXT,actor TEXT,approved_at TEXT,
 PRIMARY KEY(report,change),FOREIGN KEY(report) REFERENCES reports(id),FOREIGN KEY(actor) REFERENCES people(actor));
CREATE TABLE IF NOT EXISTS connections(w TEXT,p TEXT,repo TEXT UNIQUE,owner TEXT,mode TEXT,repository_id INTEGER,app_id INTEGER,enabled INTEGER,PRIMARY KEY(w,p));
CREATE TABLE IF NOT EXISTS heads(w TEXT,p TEXT,pr INTEGER,sha TEXT,polled TEXT,PRIMARY KEY(w,p,pr));
CREATE TABLE IF NOT EXISTS deliveries(w TEXT,p TEXT,delivery TEXT,report TEXT,pr INTEGER,sha TEXT,
 PRIMARY KEY(w,p,delivery));
CREATE TABLE IF NOT EXISTS checks(id TEXT PRIMARY KEY,report TEXT,pr INTEGER,sha TEXT,state TEXT,
 provider_id TEXT,summary TEXT,created TEXT,UNIQUE(report,pr,sha));
CREATE TABLE IF NOT EXISTS reruns(id TEXT PRIMARY KEY,w TEXT,p TEXT,report TEXT,actor TEXT,pr INTEGER,sha TEXT,
 run INTEGER,attempt INTEGER,requested TEXT,state TEXT,next_attempt INTEGER,receipt TEXT,
 UNIQUE(w,p,run,attempt));
"""


def now():
    return datetime.now(timezone.utc).isoformat()


class Denied(ValueError):
    pass


@contextmanager
def transaction(path):
    db = sqlite3.connect(path, timeout=30)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        yield db
        db.commit()
    finally:
        db.close()


class Team:
    def __init__(self, path, *, clock=None):
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        with transaction(self.path) as db:
            db.executescript(SCHEMA)

    def person(self, actor, expires=None):
        """Operator console only. Rotation invalidates old browser/API credentials."""
        payload.identifier(actor)
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        with transaction(self.path) as db:
            db.execute("INSERT INTO people VALUES(?,?) ON CONFLICT(actor) DO UPDATE SET credential=excluded.credential",
                       (actor,digest))
            db.execute("DELETE FROM credential_expiry WHERE actor=?", (actor,))
            if expires is not None:
                db.execute("INSERT INTO credential_expiry VALUES(?,?)",(actor,utc(expires).isoformat()))
        return token

    def authenticate(self, db, token):
        row = db.execute("SELECT actor,expires FROM people LEFT JOIN credential_expiry USING(actor) WHERE credential=?",
                         (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
        if not row or (row["expires"] and self.clock() >= utc(row["expires"])):
            raise Denied("Sign in with a valid team credential.")
        return row[0]

    def project(self, w, p, repo):
        with transaction(self.path) as db:
            db.execute("INSERT INTO projects VALUES(?,?,?)",
                       (payload.identifier(w),payload.identifier(p),payload.repository(repo)))

    def grant(self, w, p, actor, role):
        if role not in ("owner","uploader","reviewer","revoked"):
            raise ValueError("Unknown role.")
        with transaction(self.path) as db:
            db.execute("INSERT INTO members VALUES(?,?,?,?) ON CONFLICT(w,p,actor) DO UPDATE SET role=excluded.role",
                       (w,p,actor,role))

    def map(self, w, p, actor, local):
        with transaction(self.path) as db:
            db.execute("INSERT INTO mappings VALUES(?,?,?,?)",(w,p,actor,local))

    def access(self, db, token, w, p, roles=("owner","uploader","reviewer")):
        actor = self.authenticate(db,token)
        member = db.execute("SELECT role FROM members WHERE w=? AND p=? AND actor=?",(w,p,actor)).fetchone()
        if not member or member[0] not in roles:
            raise Denied("Report or action unavailable.")
        return actor

    def upload(self, token, raw):
        if len(raw) > 1024 * 1024:
            raise ValueError("Shared report exceeds limit.")
        d = json.loads(raw)
        packet=d
        detail=None
        if isinstance(d,dict) and set(d)=={"summary","handoff"}:
            from .handoff import validate
            detail=d["handoff"]
            validate(detail)
            d=d["summary"]
        payload.validate(d)
        if raw != payload.encoded(packet):
            raise ValueError("Expected the canonical preview bytes.")
        w,p = d["workspace"], d["project"]
        with transaction(self.path) as db:
            actor = self.access(db,token,w,p,("owner","uploader"))
            local = d["local_project"] or ("run-" + d["source_run"])
            mapped = db.execute("SELECT 1 FROM mappings m JOIN projects t USING(w,p) WHERE w=? AND p=? "
                                "AND actor=? AND local=? AND repo=?",(w,p,actor,local,d["repository"])).fetchone()
            if not mapped:
                raise Denied("Local project has no authorized destination mapping.")
            row = db.execute("SELECT id,body FROM reports WHERE w=? AND p=? AND actor=? AND source=?",
                             (w,p,actor,d["source_run"])).fetchone()
            summary=payload.encoded(d)
            if detail and detail["owner"] and not db.execute("SELECT 1 FROM members WHERE w=? AND p=? AND actor=? AND role!='revoked'",
                    (w,p,detail["owner"])).fetchone():
                raise Denied("Select an assignee with access to this project.")
            if row:
                if row["body"] != summary:
                    raise ValueError("This source run has already been shared with different contents.")
                rid=row["id"]
            else:
                rid=uuid4().hex
                db.execute("INSERT INTO reports VALUES(?,?,?,?,?,?,?)",(rid,w,p,actor,d["source_run"],now(),summary))
            if detail:
                db.execute("INSERT OR IGNORE INTO finding_handoffs VALUES(?,?,?)",(rid,hashlib.sha256(raw).hexdigest(),raw))
            return rid

    def handoffs(self,token,rid):
        with transaction(self.path) as db:
            self.record(db,token,rid)
            return [json.loads(row[0])["handoff"] for row in db.execute(
                "SELECT body FROM finding_handoffs WHERE report=? ORDER BY rowid",(rid,))]

    def list(self, token):
        with transaction(self.path) as db:
            actor = self.authenticate(db,token)
            rows = db.execute("SELECT r.id,r.w,r.p,r.actor,r.uploaded FROM reports r JOIN members m USING(w,p) "
                              "WHERE m.actor=? AND m.role!='revoked' ORDER BY uploaded DESC",(actor,))
            return [dict(row) for row in rows]

    def record(self, db, token, rid, roles=("owner","reviewer","uploader")):
        self.authenticate(db,token)
        row = db.execute("SELECT * FROM reports WHERE id=?",(rid,)).fetchone()
        if not row:
            raise Denied("Report or action unavailable.")
        actor = self.access(db,token,row["w"],row["p"],roles)
        return dict(row), actor

    def approve_change(self, token, rid, key):
        from prism.infra.shared import changes
        with transaction(self.path) as db:
            row, actor = self.record(db, token, rid, ("owner", "reviewer"))
            body = json.loads(row["body"])
            item = dict(changes(body)).get(key)
            self_approval = body.get("infrastructure", {}).get("environment") == "production" and actor == row["actor"]
            if self_approval or not item or item["approval"] != "pending" or item["approver"] != actor:
                raise Denied("Approval unavailable for this actor or change.")
            db.execute("INSERT OR IGNORE INTO infra_approvals VALUES(?,?,?,?,?)",
                       (rid, key, body["snapshot"], actor, now()))

    def approvals(self, token, rid):
        with transaction(self.path) as db:
            self.record(db, token, rid)
            return [dict(r) for r in db.execute("SELECT * FROM infra_approvals WHERE report=? ORDER BY change", (rid,))]

    def read(self, token, rid):
        with transaction(self.path) as db:
            return self.record(db,token,rid)[0]


@contextmanager
def operation_lock(path, name):
    """Serialize one provider workflow on the supported Unix host, across processes."""
    import fcntl
    fd = os.open(str(path) + "." + name + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)
