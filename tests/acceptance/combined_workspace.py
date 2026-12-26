"""Verify a signed pilot and a scheduled observation coexist through backup and restore."""
import json
import sys
from pathlib import Path

from phase4_share import URL, request
from phase7_fixture import BACKUPS, Gateway
from phase9 import command
from pilot_first import post
from prism.team.store import Team, transaction
from prism.team.worker import tick
from prism.ui.workspace import Workspace


def run(case, work):
    work.mkdir(mode=0o700)
    fixture = json.loads((case / "browser-private.json").read_bytes())
    cli = Path(sys.executable).with_name("prism-team")
    database = work / "team.db"
    command(cli, "--db", fixture["db"], "backup-pilot", work / "seed")
    command(cli, "--db", database, "restore-pilot", work / "seed")
    site = Workspace(Team(database), URL)
    alice, ben, eve = (fixture["tokens"][k] for k in ("alice", "ben", "eve"))
    pilot = "/pilots/" + fixture["pid"]
    export = pilot + "/reviews/" + fixture["second"] + ".json"
    assert pilot.encode() in request(site, ben, "/pilots")[1]
    assert pilot.encode() not in request(site, eve, "/pilots")[1]
    status, signed = request(site, ben, export)
    assert status == 200 and json.loads(signed)["signature"]["reviewer_decision"] == "endorse"
    with transaction(database) as db:
        dep = db.execute("SELECT id FROM deployments WHERE w='release' AND p='widget' AND current=1 AND service='checkout'").fetchone()[0]
    schedules = f"/s/{dep}/schedules"
    assert schedules.encode() in request(site, ben, "/services")[1]
    status, _ = post(site, alice, schedules, "schedule/" + dep, action="enable",
                     source=BACKUPS[0]["id"], interval="60", placement="shared")
    assert status == 303
    gateway = Gateway()
    site.sentinel.get = gateway.get
    tick(site.sentinel, "integrated-test")
    assert gateway.calls == [BACKUPS[0]["id"]]
    command(cli, "--db", database, "backup-pilot", work / "combined")
    restored = work / "restored.db"
    command(cli, "--db", restored, "restore-pilot", work / "combined")
    reopened = Workspace(Team(restored), URL)
    assert request(reopened, ben, export) == (200, signed)
    status, page = request(reopened, ben, schedules)
    assert status == 200 and b"integrated-test" in page
    for path in (export, schedules):
        assert request(reopened, eve, path)[0] == 403
    print("PASS signed pilot, scheduled observation, combined restore and project isolation")


if __name__ == "__main__":
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
