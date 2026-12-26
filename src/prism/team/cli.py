"""Operator provisioning, local preview and explicit sharing."""
import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from wsgiref.simple_server import make_server

from . import payload
from .client import upload
from .store import Team
from .web import Site


def main(argv=None):
    p = argparse.ArgumentParser(prog="prism-team")
    p.add_argument("--db", default=os.getenv("PRISM_TEAM_DB", str(Path.home()/".prism-team"/"team.db")))
    commands = p.add_subparsers(dest="cmd",required=True)
    for name,fields in {"person":"actor","project":"workspace project repository","grant":"workspace project actor role",
                        "map":"workspace project actor local_id","serve":"","preview":"run workspace project repository",
                        "upload":"run workspace project repository"}.items():
        cmd = commands.add_parser(name)
        for field in fields.split():
            cmd.add_argument(field)
        if name in ("preview","upload","serve"):
            cmd.add_argument("--origin",default="http://127.0.0.1:8610")
        if name == "person":
            cmd.add_argument("--expires",help="UTC credential expiry (ISO 8601)")
        if name == "upload":
            cmd.add_argument("--approve",required=True)
        if name == "serve":
            cmd.add_argument("--port",type=int,default=8610)
    pilot=commands.add_parser("register-pilot")
    for field in ("workspace","project","workload","service_owner","platform_owner","reviewer","report","change","recovery"):
        pilot.add_argument(field)
    pilot.add_argument("revision",type=int)
    commands.add_parser("backup-pilot").add_argument("directory",type=Path)
    commands.add_parser("restore-pilot").add_argument("directory",type=Path)
    commands.add_parser("purge-pilot")
    recovery = commands.add_parser("register-recovery-plan")
    for field in ("workspace","project","plan","data"):
        recovery.add_argument(field)
    commands.add_parser("register-service").add_argument("config",type=Path)
    alert = commands.add_parser("approve-alert")
    for field in ("workspace","project","name","destination"):
        alert.add_argument(field)
    alert.add_argument("--credential-env")
    probe = commands.add_parser("test-source")
    probe.add_argument("deployment")
    probe.add_argument("source")
    from .operations import add_commands, command, Operations
    add_commands(commands)
    args = p.parse_args(argv)
    try:
        if args.cmd in ("preview","upload"):
            raw = payload.preview(args.run,args.workspace,args.project,args.repository)
            if args.cmd == "preview":
                print(payload.origin(args.origin), raw.decode(), "Approval " + payload.approval(args.origin,raw), sep="\n")
            else:
                print(upload(args.origin,os.environ["PRISM_TEAM_TOKEN"],raw,args.approve))
            return 0
        if args.cmd in ("backup-pilot","restore-pilot"):
            from .pilot_backup import backup, restore
            (backup if args.cmd=="backup-pilot" else restore)(Path(args.db),args.directory)
            return 0
        team = Team(args.db)
        if args.cmd=="register-pilot":
            from .pilot import Pilot
            print(Pilot(team).register(os.environ["PRISM_TEAM_TOKEN"],args.workspace,args.project,args.workload,
                  args.service_owner,args.platform_owner,args.reviewer,args.report,args.change,args.recovery,args.revision))
            return 0
        if args.cmd=="purge-pilot":
            from .pilot import Pilot
            from .store import transaction
            pilot=Pilot(team)
            with transaction(team.path) as db:
                pilot.purge(db)
            return 0
        if args.cmd=="register-recovery-plan":
            from .recovery.store import Recovery
            from .sentinel import Sentinel
            Sentinel(team)
            files=[]
            for file in (args.plan,args.data):
                with Path(file).open("rb") as stream:
                    raw=stream.read(1048577)
                if len(raw)>1048576:
                    raise ValueError("Recovery input exceeds 1 MiB.")
                files.append(json.loads(raw))
            print(Recovery(team).register(os.environ["PRISM_TEAM_TOKEN"],args.workspace,args.project,*files))
        elif args.cmd=="approve-alert":
            from .incidents import approve
            from .sentinel import Sentinel
            approve(team,os.environ["PRISM_TEAM_TOKEN"],args.workspace,args.project,args.name,args.destination,
                    args.credential_env,Sentinel(team).clock)
        elif args.cmd in ("register-service","test-source"):
            from .sentinel import Sentinel
            registry = Sentinel(team)
            token = os.environ["PRISM_TEAM_TOKEN"]
            if args.cmd == "register-service":
                with args.config.open("rb") as stream:
                    raw = stream.read(65537)
                if len(raw)>65536:
                    raise ValueError("Service configuration exceeds 64 KiB.")
                try:
                    config = json.loads(raw)
                    deployment = registry.register(token,config)
                except (TypeError,AttributeError):
                    raise ValueError("Invalid service configuration fields.") from None
                print(deployment)
            else:
                result = registry.read(token,args.deployment,test=args.source)[1][0]
                print(result["source"],result["outcome"],result["fetched"])
                return 0 if result["outcome"]=="success" else 4
        elif args.cmd == "person":
            print(team.person(args.actor,args.expires))
        elif args.cmd == "project":
            team.project(args.workspace,args.project,args.repository)
        elif args.cmd == "grant":
            team.grant(args.workspace,args.project,args.actor,args.role)
        elif args.cmd == "map":
            team.map(args.workspace,args.project,args.actor,args.local_id)
        elif args.cmd == "serve":
            app = Site(team,args.origin,Operations(team))
            with make_server("127.0.0.1",args.port,app) as server:
                print(f"Team review at {args.origin}",flush=True)
                server.serve_forever()
        else:
            command(team,args)
    except (OSError,ValueError,KeyError,sqlite3.Error) as e:
        print(str(e),file=sys.stderr)
        return 4
    return 0
