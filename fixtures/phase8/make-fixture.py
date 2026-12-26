"""Commit synthetic orders to the source application database and snapshot two prefixes."""
import json
import sqlite3
import tempfile
from pathlib import Path

def generate():
    backups={}
    with tempfile.TemporaryDirectory() as tmp, sqlite3.connect(Path(tmp)/"source.db") as db:
        db.execute("CREATE TABLE orders(seq INTEGER PRIMARY KEY, id TEXT UNIQUE, committed TEXT, amount INTEGER)")
        def snapshot():
            return [dict(id=r[0],committed=r[1],amount=r[2]) for r in db.execute("SELECT id,committed,amount FROM orders ORDER BY seq")]
        for idx,hm in enumerate(("09:10","09:30","09:42","09:55","09:59"),1):
            db.execute("INSERT INTO orders(id,committed,amount) VALUES(?,?,?)",(f"order-{idx}",f"2027-01-02T{hm}:00Z",idx*125))
            db.commit()
            if idx in (3,4):
                backups["A" if idx==3 else "B"]=dict(expected_order=f"order-{idx}",records=snapshot())
        return dict(format="orders-v1",journal=snapshot(),backups=backups)
if __name__=="__main__":
    Path(__file__).with_name("data.json").write_text(json.dumps(generate(),indent=2)+"\n")
