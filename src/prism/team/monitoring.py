"""Bounded read-only monitoring requests and their allowlisted observations."""
import json
import math
import os
import re
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from .client import NoRedirect
from .payload import identifier, origin


class SourceFailure(ValueError):
    """Only static, token-free diagnostics are propagated to the UI."""


def require(test):
    if not test:
        raise ValueError("Invalid monitoring configuration or observation.")


def utc(value):
    require(isinstance(value, str) and len(value) <= 40)
    stamp = datetime.fromisoformat(value)
    require(stamp.utcoffset() is not None)
    return stamp.astimezone(timezone.utc)


def configure(source):
    from . import sre
    common = {"id", "kind", "origin"}
    require(isinstance(source, dict) and source.get("kind") in ("prometheus", "alert-history", "active-alerts", *sre.KINDS))
    metric = source["kind"] == "prometheus"
    keys = common | ({"metric","unit"} if metric else set())
    if metric and "datasource_uid" in source:
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,40}", source["datasource_uid"]))
        keys.add("datasource_uid")
    if metric and ("job" in source or "instance" in source):
        for field in ("job", "instance"):
            value = source.get(field)
            require(isinstance(value, str) and 0 < len(value) <= 200 and value.isprintable())
        keys.update(("job", "instance"))
    if source["kind"] in sre.KINDS:
        keys |= sre.fields(source)
    require(set(source) in (keys, keys | {"credential_env"}))
    identifier(source["id"])
    url = origin(source["origin"])
    require(urlsplit(url).port is None or 0 < urlsplit(url).port < 65536)
    if "credential_env" in source:
        require(url.startswith("https://") and re.fullmatch(r"PRISM_MONITOR_[A-Z][A-Z0-9_]{0,63}",source["credential_env"]))
    if metric:
        require(re.fullmatch(r"[a-zA-Z_:][a-zA-Z0-9_:]{0,79}",source["metric"]))
        require(re.fullmatch(r"[A-Za-z0-9%][A-Za-z0-9%./_-]{0,31}",source["unit"]))
    return dict(source, origin=url)


READ_TIMEOUT_SECONDS = 2
MAX_RESPONSE_BYTES = 262144


def get_json(url, source):
    headers = {"Accept":"application/json"}
    if "credential_env" in source:
        key = os.environ.get(source["credential_env"])
        if os.environ.get(source["credential_env"] + "_ORIGIN") != source["origin"]:
            raise SourceFailure("Credential destination is not approved on the collector.")
        if not key or "\n" in key or "\r" in key:
            raise SourceFailure("Credential is unavailable on the collector.")
        headers["Authorization"] = "Bearer "+key
    req = Request(url, headers=headers)
    try:
        with build_opener(ProxyHandler({}),NoRedirect()).open(req, timeout=READ_TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_RESPONSE_BYTES+1)
    except HTTPError as error:
        if error.code in (401, 403):
            raise SourceFailure("Endpoint denied authentication or read access.") from None
        if error.code == 404 and "datasource_uid" in source:
            raise SourceFailure("Grafana proxy returned 404. Check the data source UID and Grafana address.") from None
        raise SourceFailure(f"Endpoint returned HTTP {error.code}.") from None
    except (OSError, URLError):
        raise SourceFailure("Collector could not reach the endpoint or timed out. Check DNS, TLS and connectivity.") from None
    require(len(raw) <= MAX_RESPONSE_BYTES)
    return json.loads(raw)


def observe(source, service, env, digest, since, until, get=get_json):
    scope = {"service":service, "environment":env, "digest":digest}
    kind = source["kind"]
    from . import sre
    if kind in sre.KINDS:
        return sre.observe(source,scope,until,get)
    if kind == "prometheus":
        selector = {k:source[k] for k in ("job","instance")} if "job" in source else scope
        labels = ",".join(k+"="+json.dumps(v) for k,v in selector.items())
        query = source["metric"]+"{"+labels+"}[5m]"
        base = source["origin"]
        if "datasource_uid" in source:
            base += "/api/datasources/proxy/uid/" + source["datasource_uid"]
        data = get(base+"/api/v1/query?"+urlencode({"query":query,"time":until.isoformat()}),source)
        require(data["status"] == "success" and not data.get("warnings") and data["data"]["resultType"] == "matrix")
        rows = data["data"]["result"]
        require(isinstance(rows,list))
        if not rows:
            raise SourceFailure("No matching series with samples in the five-minute window. Check target labels and scrape time.")
        if len(rows) != 1:
            raise SourceFailure("Multiple series matched. Select a unique job and instance.")
        row = rows[0]
        require(isinstance(row,dict) and isinstance(row.get("metric"),dict))
        require(all(row["metric"].get(k)==v for k,v in {**selector,"__name__":source["metric"]}.items()))
        require(all(row["metric"].get(k,v)==v for k,v in scope.items()))
        values = row["values"]
        require(isinstance(values,list) and values)
        seconds, raw_value = values[-1]
        require(type(seconds) in (float,int) and isinstance(raw_value,str))
        stamp = datetime.fromtimestamp(seconds,timezone.utc)
        value = float(raw_value)
        require(math.isfinite(value) and stamp <= until)
        if stamp < until-timedelta(minutes=5):
            raise SourceFailure("Latest returned sample is stale (older than five minutes).")
        return dict(observed=stamp.isoformat(),start=stamp.isoformat(),end=stamp.isoformat(),
                    coverage="sample",name=source["metric"],value=value,unit=source["unit"])
    history = kind == "alert-history"
    params = dict(scope, until=until.isoformat())
    if history:
        params["since"] = since.isoformat()
    data = get(source["origin"]+("/v1/alerts/history?" if history else "/v1/alerts/active?")+urlencode(params),source)
    require(data["scope"] == scope and data["complete"] is True)
    observed = utc(data["observed_at"])
    require(observed <= until)
    start = utc(data["start"]) if history else observed
    end = utc(data["end"]) if history else observed
    require(start <= end <= observed and (not history or since <= start and (end > since or since == until)))
    require(isinstance(data["alerts"],list) and len(data["alerts"]) <= 500)
    events = []
    for alert in data["alerts"]:
        stamp = utc(alert["at"])
        require(stamp <= end and (not history or start < stamp) and
                alert["state"] in (("firing","resolved") if history else ("firing",)))
        events.append(dict(name=identifier(alert["name"]),state=alert["state"],at=stamp.isoformat()))
    return dict(observed=observed.isoformat(),start=start.isoformat(),end=end.isoformat(),
                coverage="history" if history else "active-only",alerts=events)
