"""Synthetic orders restore adapter. A new SQLite target and read-only application per run."""
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
from wsgiref.util import setup_testing_defaults

from ..monitoring import utc
from ..payload import identifier
from ..store import now


def check(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def validate_dataset(data):
    check(isinstance(data, dict) and set(data)=={"format","journal","backups"} and data["format"]=="orders-v1",
          "Expected an orders-v1 synthetic data set.")
    def records(rows):
        check(isinstance(rows,list) and len(rows)<=1000,"Expected at most 1000 synthetic orders.")
        for r in rows:
            check(isinstance(r,dict) and set(r)=={"id","committed","amount"},"Invalid order fields.")
            identifier(r["id"])
            utc(r["committed"])
            check(type(r["amount"]) is int and 0<=r["amount"]<=2**53,"Invalid order amount.")
    journal=data["journal"]
    records(journal)
    stamps=[utc(r["committed"]) for r in journal]
    check(journal and sorted(set(stamps))==stamps and len({r["id"] for r in journal})==len(journal),
          "The trusted journal requires unique orders in strictly increasing commit order.")
    check(isinstance(data["backups"],dict) and 1<=len(data["backups"])<=16,"Expected 1 to 16 backup snapshots.")
    for label,backup in data["backups"].items():
        identifier(label)
        check(isinstance(backup,dict) and set(backup)=={"expected_order","records"},"Invalid snapshot fields.")
        check(backup["expected_order"] in {r["id"] for r in journal},"Expected order missing from trusted journal.")
        records(backup["records"])


class OrdersApp:
    """Small read-only WSGI application backed by the restored database."""
    def __init__(self, database):
        self.database=database

    def __call__(self, env, start):
        path=env.get("PATH_INFO","")
        with closing(sqlite3.connect(self.database.as_uri()+"?mode=ro",uri=True)) as db:
            db.row_factory=sqlite3.Row
            if path=="/orders":
                value=[dict(r) for r in db.execute("SELECT id,committed,amount FROM orders ORDER BY seq")]
            elif path.startswith("/orders/"):
                row=db.execute("SELECT id,committed,amount FROM orders WHERE id=?",(path[8:],)).fetchone()
                value=dict(row) if row else None
            else:
                value=None
        start("200 OK" if value is not None else "404 Not Found",[("Content-Type","application/json")])
        return [encoded(value)]


def read(app,path):
    env={}
    setup_testing_defaults(env)
    env["PATH_INFO"]=path
    status=[]
    body=b"".join(app(env,lambda code,headers:status.append(int(code.split()[0]))))
    return dict(path=path,status=status[0],sha256=hashlib.sha256(body).hexdigest()),json.loads(body)


def objective(target,seconds):
    return dict(target_minutes=target,observed_seconds=seconds,observed_minutes=None if seconds is None else seconds/60,
                outcome="UNVERIFIED" if seconds is None else "PASS" if seconds<=target*60 else "MISS")


def restore(data,label,plan,boundary,availability,validate):
    check(label in data["backups"],"Unknown backup for this pinned plan.")
    check(type(validate) is bool,"Invalid validation control.")
    try:
        stop=utc(boundary)
        available=utc(availability) if availability else None
    except (TypeError,ValueError,OverflowError):
        raise ValueError("Provide an interruption and, if supplied, an availability time with a UTC offset.") from None
    backup=data["backups"][label]
    journal=data["journal"]
    tip=next(i for i,r in enumerate(journal) if r["id"]==backup["expected_order"])
    expected=journal[:tip+1]
    e=dict(adapter="orders-v1",target_id=uuid4().hex,started_at=now(),journal_sha256=digest(journal),
           backup=label,backup_sha256=digest(backup),expected_order=expected[-1],expected_prefix_sha256=digest(expected),
           responses=[],validation="unverified",gaps=[])
    point=None
    with TemporaryDirectory(prefix="prism-orders-") as private:
        target=Path(private).resolve()/(e["target_id"]+".db")
        with closing(sqlite3.connect(target)) as db:
            db.execute("CREATE TABLE orders(seq INTEGER PRIMARY KEY,id TEXT UNIQUE,committed TEXT,amount INTEGER)")
            try:
                with db:
                    db.executemany("INSERT INTO orders(id,committed,amount) VALUES(:id,:committed,:amount)",backup["records"])
            except sqlite3.IntegrityError:
                e["gaps"].append("Conflicting records prevented restoration.")
        if not validate:
            e["gaps"].append("Application validation was omitted.")
        elif not e["gaps"]:
            app=OrdersApp(target)
            prefix,rows=read(app,"/orders")
            row,order=read(app,"/orders/"+backup["expected_order"])
            prefix["count"]=len(rows)
            row["response"]=order
            e["responses"]=[prefix,row]
            if rows!=expected or order!=expected[-1] or row["status"]!=200 or prefix["status"]!=200:
                e["gaps"].append("Application readback did not match the trusted committed prefix and expected order.")
            else:
                point=utc(order["committed"])
                if point>stop:
                    e["gaps"].append("Restored commit is later than the interruption.")
                    point=None
                else:
                    e["validation"]="verified"
                    e["validated_at_actual"]=now()
    e["isolated_target_removed"]=not target.exists()
    elapsed=None
    if available is None:
        e["gaps"].append("Simulated availability time is missing.")
    elif available<stop:
        e["gaps"].append("Simulated availability precedes interruption.")
    elif point is not None:
        elapsed=(available-stop).total_seconds()
    e["finished_at"]=now()
    return dict(simulated=dict(interrupted_at=stop.isoformat(),reported_available_at=available.isoformat() if available else None,
                               validated_available_at=available.isoformat() if elapsed is not None else None,
                               verified_recovery_point=point.isoformat() if point else None),
                execution=e,rto=objective(plan["rto_minutes"],elapsed),
                rpo=objective(plan["rpo_minutes"],(stop-point).total_seconds() if point else None))
