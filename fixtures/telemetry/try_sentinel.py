"""Interactive local SENTINEL demo with a private practice project and synthetic metrics."""
import argparse
import json
import os
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from wsgiref.simple_server import make_server

from prism.team.store import Team, transaction
from prism.team.web import Site

SCOPE = dict(service="demo-checkout", environment="practice", digest="sha256:" + "a" * 64)


class Metrics(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/api/v1/query":
            self.send_error(404)
            return
        sample_time = datetime.fromisoformat(parse_qs(url.query)["time"][0])
        row = dict(metric=dict(__name__="request_rate", **SCOPE),
                   values=[[sample_time.timestamp(), "12.5"]])
        body = json.dumps(dict(status="success", data=dict(resultType="matrix", result=[row]))).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def demo_account(team, directory, role):
    actor = f"demo-{role}"
    token_file = directory / f"{role}-token"
    if token_file.exists():
        token = token_file.read_text().strip()
    else:
        token = team.person(actor)
        token_file.write_text(token + "\n")
    team.grant("practice", "shop", actor, role)
    return token


def main(owner_view=False):
    os.umask(0o077)
    directory = Path(__file__).resolve().parents[2] / ".prism-start" / "sentinel-demo"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Stable loopback addresses keep both the bookmark and the registered source valid on restart.
    ui_port = 18642 if owner_view else 18640
    with HTTPServer(("127.0.0.1", 18641), Metrics) as metrics, make_server("127.0.0.1", ui_port, None) as ui:
        team = Team(directory / "demo.db")
        with transaction(team.path) as db:
            db.execute("INSERT INTO projects(w,p,repo) VALUES(?,?,?) ON CONFLICT(w,p) DO NOTHING",
                       ("practice", "shop", "example/shop"))
        reviewer = demo_account(team, directory, "reviewer")
        origin = f"http://127.0.0.1:{ui.server_port}"
        site = Site(team, origin)
        with transaction(team.path) as db:
            row = db.execute("SELECT id FROM deployments WHERE w='practice' AND p='shop' "
                             "AND service='demo-checkout' AND environment='practice' AND current=1").fetchone()
        if owner_view or not row:
            owner = demo_account(team, directory, "owner")
        if row:
            deployment = row["id"]
        else:
            source = dict(id="rate", kind="prometheus", origin=f"http://127.0.0.1:{metrics.server_port}",
                          metric="request_rate", unit="requests/s")
            deployment = site.sentinel.register(owner, dict(workspace="practice", project="shop", **SCOPE,
                                                           commit="a"*40, report=None, sources=[source]))
        ui.set_app(site)
        threading.Thread(target=metrics.serve_forever, daemon=True).start()
        if owner_view:
            print(f"Open {origin}/s/{deployment}/schedules in your regular browser.\n"
                  f"Username: demo-owner\nPassword: {owner}\n"
                  "Use Connect monitoring endpoint to add Prometheus or Grafana. Saved evidence opens the service history.", flush=True)
        else:
            print(f"Open {origin}/s/{deployment}/saved\nUsername: demo-reviewer\nPassword: {reviewer}\n"
                  "Click Refresh to record 12.5 requests/s, then open Saved evidence.", flush=True)
        print("Control+C stops the demo. Restart it to reopen the same evidence.", flush=True)
        try:
            ui.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            metrics.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", action="store_true", help="Open the project owner’s schedule controls")
    main(owner_view=parser.parse_args().owner)
