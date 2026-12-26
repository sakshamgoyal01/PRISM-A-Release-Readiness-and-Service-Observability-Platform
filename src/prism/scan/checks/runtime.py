"""Passive runtime analysis of authorized local test services (PRISM native rules).

Authorization comes only from prism.toml runtime.services entries that name a
loopback target. PRISM never infers targets from source files and never starts
repository code. It reads the traffic recorded by `prism observe` during the
developer's own tests and checks the recorded response headers and cookies.
A service that exposes a port but has no configured target, a stopped target,
or a target with no observed traffic is a coverage gap.
"""
import re
import socket
from urllib.parse import urlparse

from prism.scan import observe
from prism.scan.checks import Check

VERSION = "1"
RULES = {
    "prism.runtime.missing-csp": dict(
        priority="medium", title="HTML response without a Content-Security-Policy",
        remedy="Send a Content-Security-Policy header on HTML responses, starting with default-src 'self'."),
    "prism.runtime.missing-frame-protection": dict(
        priority="low", title="HTML response can be framed by other sites",
        remedy="Send X-Frame-Options: DENY or a CSP frame-ancestors directive."),
    "prism.runtime.missing-content-type-options": dict(
        priority="low", title="Response without X-Content-Type-Options: nosniff",
        remedy="Send X-Content-Type-Options: nosniff on every response."),
    "prism.runtime.cookie-without-httponly": dict(
        priority="medium", title="Cookie set without HttpOnly",
        remedy="Add the HttpOnly attribute so scripts cannot read the cookie."),
    "prism.runtime.cookie-without-samesite": dict(
        priority="low", title="Cookie set without SameSite",
        remedy="Add SameSite=Lax (or Strict) to the cookie."),
    "prism.runtime.server-version-disclosure": dict(
        priority="low", title="Server software version disclosed in response headers",
        remedy="Remove version numbers from the Server and X-Powered-By headers."),
    "prism.runtime.cors-any-origin-with-credentials": dict(
        priority="high", title="CORS allows any origin together with credentials",
        remedy="Allow only named origins when Access-Control-Allow-Credentials is true."),
    "prism.runtime.server-error": dict(
        priority="low", title="Server error responses observed during tests",
        remedy="Investigate the failing endpoint; unhandled errors can expose internal details."),
}
_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-fA-F-]{32,36}|[0-9a-fA-F]{24,})$")


def _endpoint(method, path):
    segments = ["{id}" if _ID_SEGMENT.match(s) else s for s in path.split("/")]
    return f"{method} {'/'.join(segments) or '/'}"


def _reachable(target, timeout=2.0):
    parsed = urlparse(target)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((parsed.hostname, port), timeout=timeout):
            return True
    except OSError:
        return False


def evaluate(exchange):
    """Yield (rule, detail) for one recorded exchange."""
    headers = exchange.get("headers", {})
    html = "text/html" in headers.get("content-type", "").lower()
    csp = headers.get("content-security-policy", "")
    if html and not csp:
        yield "prism.runtime.missing-csp", "no Content-Security-Policy header"
    if html and "x-frame-options" not in headers and "frame-ancestors" not in csp:
        yield "prism.runtime.missing-frame-protection", "no X-Frame-Options or frame-ancestors"
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        yield "prism.runtime.missing-content-type-options", "X-Content-Type-Options is not nosniff"
    for cookie in exchange.get("cookies", []):
        if "httponly" not in cookie.get("attributes", []):
            yield "prism.runtime.cookie-without-httponly", f"cookie {cookie.get('name')}"
        if "samesite" not in cookie.get("attributes", []):
            yield "prism.runtime.cookie-without-samesite", f"cookie {cookie.get('name')}"
    for name in ("server", "x-powered-by"):
        if re.search(r"\d", headers.get(name, "")):
            yield "prism.runtime.server-version-disclosure", f"{name}: {headers[name][:80]}"
    origin = headers.get("access-control-allow-origin", "")
    if origin == "*" and headers.get("access-control-allow-credentials", "").lower() == "true":
        yield "prism.runtime.cors-any-origin-with-credentials", "Access-Control-Allow-Origin: * with credentials"
    if int(exchange.get("status") or 0) >= 500:
        yield "prism.runtime.server-error", f"HTTP {exchange.get('status')}"


def run(root, inventory, config, project_id):
    check = Check("runtime.passive", "runtime", "Passive runtime analysis (DAST)", VERSION, "prism-observe",
                  tool_version=VERSION)
    configured = {s.service: s for s in config.runtime}
    exposed = sorted(path for path, service in inventory["services"].items() if service.get("exposes"))
    check.scope = dict(configured=[dict(name=s.name, service=s.service, target=s.target) for s in config.runtime],
                       services_exposing_ports=exposed, rules=sorted(RULES))
    if not configured and not exposed:
        check.fail("not-applicable", "no service exposes a port and no authorized test service is configured")
        return check
    for path in exposed:
        if path not in configured:
            check.target(path, "service", "skipped",
                         f"{path} exposes a port but prism.toml names no authorized local test target for it")
    for service in config.runtime:
        reachable = _reachable(service.target)
        session, entries = observe.latest_session(project_id, service.name)
        exchanges = [e for e in entries if e.get("kind") == "exchange"]
        endpoints = sorted({_endpoint(e.get("method", "GET"), e.get("path", "/")) for e in exchanges})
        state, reason = "complete", None
        if not reachable:
            state, reason = "failed", (f"target {service.target} for {service.name} is not reachable (the test "
                                       "service is stopped)")
        elif not exchanges:
            state, reason = "partial", (f"no traffic was observed for {service.name}; run its tests through "
                                        f"`prism observe {service.name}`")
        started = next((e.get("started") for e in entries if e.get("kind") == "session"), None)
        check.target(service.service, "service", state, reason, name=service.name, target=service.target,
                     reachable=reachable, session_started=started, requests=len(exchanges),
                     endpoints=endpoints[:200], last_request=exchanges[-1]["time"] if exchanges else None)
        seen = set()
        for exchange in exchanges:
            endpoint = _endpoint(exchange.get("method", "GET"), exchange.get("path", "/"))
            for rule, detail in evaluate(exchange):
                if (rule, endpoint, detail) in seen:
                    continue
                seen.add((rule, endpoint, detail))
                meta = RULES[rule]
                check.finding(rule, service.service, f"endpoint={endpoint};detail={detail}", meta["priority"],
                              meta["title"], f"{meta['title']} on {endpoint} of {service.name} ({detail}), observed "
                              f"in test traffic recorded {exchange.get('time', '')[:19]}.", service=service.service,
                              severity=meta["priority"].upper(), remedy=meta["remedy"], endpoint=endpoint,
                              runtime_service=service.name)
    return check
