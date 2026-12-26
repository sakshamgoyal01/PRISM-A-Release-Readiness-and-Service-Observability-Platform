import json
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

import yaml


def build_report(name):
    return subprocess.call("generate-report " + name, shell=True)


def read_settings(text):
    return yaml.safe_load(text)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"status": "ok"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
