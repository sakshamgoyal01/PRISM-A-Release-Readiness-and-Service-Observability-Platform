"""Wait for the host-visible metric used by the team TLS browser journey."""
import json
import sys
import time
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener

ENDPOINTS = {
    "Prometheus": "http://127.0.0.1:19090/api/v1/query",
    "Grafana": "http://127.0.0.1:13000/api/datasources/proxy/uid/prism-demo/api/v1/query",
}
QUERY = 'up{job="prism-demo",instance="localhost:9090"}[5m]'


def check(open_url, endpoint):
    with open_url(endpoint + "?" + urlencode({"query": QUERY}), timeout=2) as response:
        data = json.load(response)
    matrix = data.get("data") or {}
    rows = matrix.get("result") or []
    if (data.get("status") != "success" or matrix.get("resultType") != "matrix"
            or len(rows) != 1 or not rows[0].get("values")
            or float(rows[0]["values"][-1][1]) != 1):
        raise ValueError("waiting for a successful scrape of prism-demo")


def main():
    open_url = build_opener(ProxyHandler({})).open
    pending = dict(ENDPOINTS)
    errors = {}
    deadline = time.monotonic() + 60
    while pending and time.monotonic() < deadline:
        for provider, endpoint in list(pending.items()):
            try:
                check(open_url, endpoint)
            except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
                errors[provider] = str(exc)
            else:
                print(f"{provider} ready at {endpoint}")
                del pending[provider]
        if pending:
            time.sleep(1)
    for provider, endpoint in pending.items():
        print(f"{provider} unavailable at {endpoint}: {errors[provider]}", file=sys.stderr)
    return int(bool(pending))


if __name__ == "__main__":
    sys.exit(main())
