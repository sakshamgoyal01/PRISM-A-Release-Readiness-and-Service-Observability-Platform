"""Local test services for the monorepo fixture (standard library only).

These stand in for the fixture's api and web services as a developer would run
them for their tests. They listen on 127.0.0.1 only. Usage:

    python tests/acceptance/runtime_services.py [--api PORT] [--web PORT]
"""
import argparse
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Api(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b'{"status": "ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.path.startswith("/login"):
            self.send_header("Set-Cookie", "session=fixture-session-value; Path=/; SameSite=Lax")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Web(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.endswith(".js"):
            body, kind = b"console.log('fixture');", "application/javascript"
        else:
            body, kind = b"<!doctype html><title>fixture</title><p>web</p>", "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", type=int)
    parser.add_argument("--web", type=int)
    args = parser.parse_args()
    servers = [ThreadingHTTPServer(("127.0.0.1", port), handler)
               for port, handler in ((args.api, Api), (args.web, Web)) if port]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print("ready", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
