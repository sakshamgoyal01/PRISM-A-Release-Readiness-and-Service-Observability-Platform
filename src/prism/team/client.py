"""Explicit upload of preview bytes, with no redirects or proxy forwarding."""
import json
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .payload import approval, origin


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def upload(url, token, raw, approved):
    url = origin(url)
    if approved != approval(url, raw):
        raise ValueError("Payload or destination changed. Preview and approve again.")
    request = Request(url + "/reports", data=raw, method="POST", headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json", "X-Prism-Approval": approved})
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=15) as response:
            return json.load(response)["id"]
    except HTTPError as e:
        raise ValueError(f"Team service declined the upload (HTTP {e.code}).") from None
