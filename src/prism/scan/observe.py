"""Passive observation of an authorized local test service.

`prism observe` starts a loopback reverse proxy in front of a service named in
prism.toml. The developer points their normal tests at the proxy; PRISM sends
no traffic of its own. For each exchange it records only the method, path
(query string removed), status and the response headers that the passive rules
read. Cookie values, request headers and bodies are never stored.
"""
import http.client
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

from prism.storage import runs

RECORDED_HEADERS = ("content-type", "content-security-policy", "x-content-type-options", "x-frame-options",
                    "strict-transport-security", "server", "x-powered-by", "access-control-allow-origin",
                    "access-control-allow-credentials")
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
              "transfer-encoding", "upgrade", "host", "content-length"}
MAX_BODY = 32 * 1024 * 1024
MAX_EXCHANGES = 100_000


def directory(project_id, service_name):
    if not re.fullmatch(r"[0-9a-f]{16,64}", project_id or "") or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", service_name):
        raise ValueError("Invalid project or service name for observations.")
    return runs.home() / "observations" / project_id / service_name


def _cookie(header):
    parts = [p.strip() for p in header.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attributes = sorted({p.split("=", 1)[0].strip().lower() for p in parts[1:] if p})
    same_site = next((p.split("=", 1)[1].strip().lower() for p in parts[1:] if p.lower().startswith("samesite=")), None)
    return dict(name=name[:128], attributes=attributes, samesite=same_site)


def record(response_headers, method, path, status):
    headers = {}
    cookies = []
    for name, value in response_headers:
        lower = name.lower()
        if lower == "set-cookie":
            cookies.append(_cookie(value))
        elif lower in RECORDED_HEADERS:
            headers[lower] = value[:512]
    return dict(time=datetime.now(timezone.utc).isoformat(), method=method, path=urlparse(path).path[:512] or "/",
                status=status, headers=headers, cookies=cookies)


class Session:
    def __init__(self, project_id, service_name, target):
        self.target = urlparse(target)
        folder = directory(project_id, service_name)
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.path = folder / f"{stamp}-{uuid4().hex[:8]}.jsonl"
        self.lock = threading.Lock()
        self.count = 0
        header = dict(kind="session", service=service_name, target=target, started=datetime.now(timezone.utc).isoformat())
        self._write(header)

    def _write(self, entry):
        with self.lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as out:
                out.write(json.dumps(entry, sort_keys=True) + "\n")

    def add(self, entry):
        if self.count >= MAX_EXCHANGES:
            return
        self.count += 1
        self._write(dict(kind="exchange", **entry))


def _handler(session):
    class Proxy(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _forward(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self.send_error(413)
                return
            body = self.rfile.read(length) if length else None
            target = session.target
            connection_class = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
            connection = connection_class(target.hostname, target.port, timeout=60)
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}
            headers["Host"] = target.netloc
            try:
                connection.request(self.command, self.path, body=body, headers=headers)
                response = connection.getresponse()
                payload = response.read(MAX_BODY + 1)[:MAX_BODY]
            except OSError as error:
                self.send_error(502, f"PRISM observe could not reach the test service: {error}")
                return
            finally:
                connection.close()
            session.add(record(response.getheaders(), self.command, self.path, response.status))
            self.send_response(response.status, response.reason)
            for name, value in response.getheaders():
                if name.lower() not in HOP_BY_HOP:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward

    return Proxy


def serve(project_id, service_name, target, port=0, ready=None, stop=None):
    """Run the proxy on 127.0.0.1 until `stop` is set (or forever). Returns the session file."""
    session = Session(project_id, service_name, target)
    server = ThreadingHTTPServer(("127.0.0.1", port), _handler(session))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    if ready is not None:
        ready(server.server_address[1], session.path)
    try:
        while stop is None or not stop.is_set():
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return session.path


def latest_session(project_id, service_name):
    folder = directory(project_id, service_name)
    sessions = sorted(p for p in folder.glob("*.jsonl") if p.is_file() and not p.is_symlink()) if folder.is_dir() else []
    if not sessions:
        return None, []
    path = sessions[-1]
    entries = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
    return path, entries
