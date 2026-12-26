"""Passive runtime analysis: the observe proxy, the native rules and the coverage gaps."""
import json
import socket
import threading
import unittest
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from prism import service
from prism.blackbox import repository
from prism.scan import observe
from prism.scan.checks import runtime
from tests.helpers import isolated_home


class TestService(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        if self.path.startswith("/login"):
            self.send_header("Set-Cookie", "session=secret-session-value; Path=/; SameSite=Lax")
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            body = b'{"ok": true}'
        else:
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "fixture/1.2.3")
            body = b"<html><body>hi</body></html>"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def test_service():
    server = ThreadingHTTPServer(("127.0.0.1", 0), TestService)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def proxy(project_id, name, target):
    stop, started = threading.Event(), threading.Event()
    port = {}

    def ready(bound, path):
        port["value"] = bound
        started.set()

    thread = threading.Thread(target=observe.serve, args=(project_id, name, target, 0, ready, stop), daemon=True)
    thread.start()
    started.wait(5)
    try:
        yield f"http://127.0.0.1:{port['value']}"
    finally:
        stop.set()
        thread.join(5)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_repo(tmp, target):
    root = Path(tmp) / "repo"
    (root / "api").mkdir(parents=True)
    (root / "api" / "Dockerfile").write_text("FROM scratch\nEXPOSE 8080\n")
    (root / "worker").mkdir()
    (root / "worker" / "Dockerfile").write_text("FROM scratch\nEXPOSE 9000\n")
    (root / "prism.toml").write_text(f'[[runtime.services]]\nname = "api"\nservice = "api"\ntarget = "{target}"\n')
    return root


def runtime_check(report):
    check, = report["checks"]
    return check


def api_target(report):
    return next(t for t in runtime_check(report)["targets"] if t["id"] == "api")


class Runtime(unittest.TestCase):
    def test_observed_traffic_is_analyzed_and_gaps_are_precise(self):
        with isolated_home(checks="runtime.passive") as tmp, test_service() as target:
            root = make_repo(tmp, target)
            project_id = repository.project_id(repository.checkout_identity(root))
            with proxy(project_id, "api", target) as url:
                for path in ("/", "/login?user=alice&token=abc", "/items/12345"):
                    urllib.request.urlopen(url + path, timeout=5).read()
            report = service.scan(root)
            check = runtime_check(report)
            targets = {t["id"]: t for t in check["targets"]}
            self.assertEqual(targets["api"]["state"], "complete")
            self.assertEqual(targets["api"]["requests"], 3)
            self.assertEqual(targets["api"]["endpoints"], ["GET /", "GET /items/{id}", "GET /login"])
            self.assertEqual(targets["worker"]["state"], "skipped")
            self.assertIn("names no authorized local test target", targets["worker"]["reason"])
            self.assertEqual(check["outcome"], "incomplete")
            rules = {(f["rule"], f["endpoint"]) for f in report["findings"]}
            self.assertIn(("prism.runtime.cookie-without-httponly", "GET /login"), rules)
            self.assertIn(("prism.runtime.missing-csp", "GET /"), rules)
            self.assertIn(("prism.runtime.server-version-disclosure", "GET /"), rules)
            self.assertNotIn(("prism.runtime.cookie-without-samesite", "GET /login"), rules)
            stored = "".join(p.read_text() for p in (Path(tmp) / "home" / "observations").rglob("*.jsonl"))
            for leaked in ("secret-session-value", "alice", "token=abc"):
                self.assertNotIn(leaked, stored)
                self.assertNotIn(leaked, json.dumps(report))

    def test_stopped_service_and_missing_traffic_are_distinct_gaps(self):
        with isolated_home(checks="runtime.passive") as tmp:
            root = make_repo(tmp, f"http://127.0.0.1:{free_port()}")
            target = api_target(service.scan(root))
            self.assertEqual(target["state"], "failed")
            self.assertIn("not reachable", target["reason"])
        with isolated_home(checks="runtime.passive") as tmp, test_service() as url:
            root = make_repo(tmp, url)
            target = api_target(service.scan(root))
            self.assertEqual(target["state"], "partial")
            self.assertIn("no traffic was observed", target["reason"])

    def test_no_exposed_service_and_no_config_is_not_applicable(self):
        with isolated_home(checks="runtime.passive") as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "app.py").write_text("print('hi')\n")
            check = runtime_check(service.scan(root))
            self.assertEqual(check["outcome"], "not-applicable")

    def test_urls_in_source_are_never_targets(self):
        with isolated_home(checks="runtime.passive") as tmp, test_service() as url:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "client.py").write_text(f'BASE = "{url}"\n')
            (root / "Dockerfile").write_text("FROM scratch\nEXPOSE 80\n")
            check = runtime_check(service.scan(root))
            self.assertEqual([t["state"] for t in check["targets"]], ["skipped"])
            self.assertNotIn(url, json.dumps(check))

    def test_rules(self):
        exchange = dict(status=500, headers={"access-control-allow-origin": "*",
                                             "access-control-allow-credentials": "true",
                                             "x-content-type-options": "nosniff"}, cookies=[])
        self.assertEqual({rule for rule, _ in runtime.evaluate(exchange)},
                         {"prism.runtime.cors-any-origin-with-credentials", "prism.runtime.server-error"})


if __name__ == "__main__":
    unittest.main()
