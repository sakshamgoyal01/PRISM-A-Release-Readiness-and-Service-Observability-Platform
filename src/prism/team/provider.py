"""Repository-scoped stand-in and content comparison against immutable Git objects."""
import hashlib
import json
import re
import os
import subprocess

from prism.scan.inventory import TreeProof

from .store import transaction


def sha(value):
    if not isinstance(value,str) or not re.fullmatch("[a-f0-9]{40}|[a-f0-9]{64}",value):
        raise ValueError("Select a full commit SHA.")
    return value


def inventory_digest(files):
    """Match the scanner's root-files-first, sorted depth-first inventory encoding."""
    proof = TreeProof()
    for path,content_hash,mode in sorted(files, key=lambda f:(tuple(f[0].split("/")[:-1]), f[0].split("/")[-1])):
        proof.add(path, content_hash, mode == "100755")
    return proof.digest()


def commit_snapshot(directory, commit):
    def git(*args):
        return subprocess.check_output(["git","--no-replace-objects","-C",str(directory),*args])
    entries = git("ls-tree","-rz",sha(commit)).split(b"\0")
    files = []
    for entry in filter(None,entries):
        header,path = entry.split(b"\t",1)
        mode,kind,blob = header.split()
        if kind != b"blob" or mode not in (b"100644",b"100755"):
            raise ValueError("Snapshot proof requires a regular-file Git tree.")
        files.append((path.decode(),hashlib.sha256(git("cat-file","blob",blob.decode())).hexdigest(),mode.decode()))
    return inventory_digest(files)


class StandIn:
    def __init__(self, path, repo):
        self.path,self.repo = path,repo
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        with transaction(path) as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS pulls(repo TEXT,pr INTEGER,sha TEXT,snapshot TEXT,PRIMARY KEY(repo,pr));
            CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY AUTOINCREMENT,repo TEXT,pr INTEGER,sha TEXT,
             attempt INTEGER, UNIQUE(repo,pr,sha));
            CREATE TABLE IF NOT EXISTS attempts(run INTEGER,n INTEGER,body TEXT,PRIMARY KEY(run,n));
            CREATE TABLE IF NOT EXISTS writes(id INTEGER PRIMARY KEY AUTOINCREMENT,repo TEXT,verb TEXT,
             correlation TEXT,target TEXT,response TEXT,UNIQUE(repo,verb,correlation));
            CREATE TABLE IF NOT EXISTS reads(id INTEGER PRIMARY KEY, repo TEXT,method TEXT,target TEXT);
            CREATE TABLE IF NOT EXISTS faults(repo TEXT PRIMARY KEY);
            """)

    def advance(self, pr, directory, commit):
        snapshot = commit_snapshot(directory,commit)
        with transaction(self.path) as db:
            db.execute("INSERT INTO pulls VALUES(?,?,?,?) ON CONFLICT(repo,pr) DO UPDATE SET sha=excluded.sha,"
                       "snapshot=excluded.snapshot",(self.repo,pr,commit,snapshot))
            db.execute("INSERT OR IGNORE INTO runs(repo,pr,sha,attempt) VALUES(?,?,?,1)",(self.repo,pr,commit))
            run = db.execute("SELECT id FROM runs WHERE repo=? AND pr=? AND sha=?",(self.repo,pr,commit)).fetchone()[0]
            body = dict(run=run,attempt=1,sha=commit,workflow="CI",status="failure",
                        jobs=[dict(id=run*100,name="build",failed_steps=[dict(number=3,name="component tests")])])
            db.execute("INSERT OR IGNORE INTO attempts VALUES(?,?,?)",(run,1,json.dumps(body)))

    def poll(self, pr):
        with transaction(self.path) as db:
            db.execute("INSERT INTO reads(repo,method,target) VALUES(?,?,?)",(self.repo,"poll",str(pr)))
            row = db.execute("SELECT * FROM pulls WHERE repo=? AND pr=?",(self.repo,pr)).fetchone()
            if not row:
                raise ValueError("No authorized provider PR.")
            return row["sha"]

    def proof(self, pr, head):
        with transaction(self.path) as db:
            db.execute("INSERT INTO reads(repo,method,target) VALUES(?,?,?)",(self.repo,"proof",head))
            row = db.execute("SELECT snapshot FROM pulls WHERE repo=? AND pr=? AND sha=?",(self.repo,pr,head)).fetchone()
            return row[0] if row else None

    def workflows(self,pr,head):
        with transaction(self.path) as db:
            db.execute("INSERT INTO reads(repo,method,target) VALUES(?,?,?)",(self.repo,"workflows",head))
            rows = db.execute("SELECT a.body FROM attempts a JOIN runs r ON r.id=a.run AND a.n=r.attempt "
                              "WHERE r.repo=? AND r.pr=? AND r.sha=?",(self.repo,pr,head))
            return [json.loads(row[0]) for row in rows]

    def history(self,verb,correlation,head,run=None,attempt=None):
        with transaction(self.path) as db:
            db.execute("INSERT INTO reads(repo,method,target) VALUES(?,?,?)",(self.repo,"history",correlation))
            row = db.execute("SELECT response FROM writes WHERE repo=? AND verb=? AND correlation=?",
                             (self.repo,verb,correlation)).fetchone()
            return json.loads(row[0]) if row else None

    def publish(self, pr, head, key, decision, summary):
        with transaction(self.path) as db:
            row = db.execute("SELECT sha FROM pulls WHERE repo=? AND pr=?",(self.repo,pr)).fetchone()
            if not row or row[0] != head:
                raise ValueError("The provider head changed.")
            target = json.dumps(dict(pr=pr,head_sha=head,decision=decision,summary=summary))
            cur = db.execute("INSERT INTO writes(repo,verb,correlation,target) VALUES(?,'check',?,?)",
                             (self.repo,key,target))
            receipt = dict(id=str(cur.lastrowid),head_sha=head)
            db.execute("UPDATE writes SET response=? WHERE id=?",(json.dumps(receipt),cur.lastrowid))
            return receipt

    def rerun(self,pr,head,run,attempt,key):
        with transaction(self.path) as db:
            updated = db.execute("UPDATE runs SET attempt=attempt+1 WHERE repo=? AND id=? AND pr=? AND sha=? "
                                 "AND attempt=? AND sha=(SELECT sha FROM pulls WHERE repo=? AND pr=?)",
                                 (self.repo,run,pr,head,attempt,self.repo,pr))
            if updated.rowcount != 1:
                raise ValueError("Provider attempt or head changed.")
            next_attempt = attempt+1
            body = dict(run=run,attempt=next_attempt,sha=head,workflow="CI",status="queued",jobs=[])
            db.execute("INSERT INTO attempts VALUES(?,?,?)",(run,next_attempt,json.dumps(body)))
            receipt = dict(id=f"{run}/{next_attempt}",attempt=next_attempt)
            target = json.dumps(dict(pr=pr,head_sha=head,run=run,attempt=attempt))
            db.execute("INSERT INTO writes(repo,verb,correlation,target,response) VALUES(?,'rerun',?,?,?)",
                       (self.repo,key,target,json.dumps(receipt)))
            lost = db.execute("DELETE FROM faults WHERE repo=?",(self.repo,)).rowcount
        if lost:
            raise TimeoutError("Provider response lost.")
        return receipt
