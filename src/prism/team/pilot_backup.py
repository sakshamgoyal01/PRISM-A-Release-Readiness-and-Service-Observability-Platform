"""Operator-only cold backup bundle. All pilot artifacts reside in the team SQLite store."""
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def checksum(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def snapshot(source,destination):
    with closing(sqlite3.connect(source.resolve().as_uri()+"?mode=ro",uri=True)) as src, closing(sqlite3.connect(destination)) as dst:
        src.backup(dst)
        if dst.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pilot_events'").fetchone():
            dst.execute("PRAGMA secure_delete=ON")
            dst.execute("UPDATE pilot_events SET body=NULL WHERE body IS NOT NULL AND expires<=?",
                        (datetime.now(timezone.utc).isoformat(),))
            dst.commit()
        if dst.execute("PRAGMA integrity_check").fetchone()[0]!="ok" or dst.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Database integrity check failed.")
    destination.chmod(0o600)


def backup(database,bundle):
    if not database.is_file() or bundle.exists():
        raise ValueError("Select an existing store and a fresh backup directory.")
    bundle.mkdir(mode=0o700)
    try:
        files={}
        for name,path in (("team.db",database),("provider.db",Path(str(database)+".provider"))):
            if path.exists():
                snapshot(path,bundle/name)
                files[name]=checksum(bundle/name)
        (bundle/"manifest.json").write_text(json.dumps(dict(format=1,files=files),sort_keys=True))
    except BaseException:
        shutil.rmtree(bundle)
        raise


def restore(database,bundle):
    manifest=json.loads((bundle/"manifest.json").read_bytes())
    files=manifest["files"]
    if manifest["format"]!=1 or set(files) not in ({"team.db"},{"team.db","provider.db"}):
        raise ValueError("Unsupported backup manifest.")
    database.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    companion=Path(str(database)+".provider")
    if any(Path(str(p)+suffix).exists() for p in (database,companion) for suffix in ("","-shm","-wal","-journal")):
        raise ValueError("Restore requires a fresh destination.")
    created=[]
    with tempfile.TemporaryDirectory(dir=database.parent) as tmp:
        for name,digest in files.items():
            file=bundle/name
            if file.is_symlink() or checksum(file)!=digest: raise ValueError("Backup checksum mismatch.")
            snapshot(file,Path(tmp)/name)
        try:
            for name,target in (("provider.db",companion),("team.db",database)):
                if name in files:
                    os.link(Path(tmp)/name,target)
                    created.append(target)
        except BaseException:
            for target in created: target.unlink()
            raise
