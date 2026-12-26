"""Operational source contracts. Only scoped, typed evidence leaves this adapter."""
from datetime import timedelta
import hashlib
import json
import math
import re
from urllib.parse import urlencode

from .monitoring import require, utc
from .payload import identifier

SIGNALS = {"host": ("load1","load"), "patch": ("pending_updates","updates"),
           "dns": ("resolution_ms","ms"), "tls": ("remaining_days","days"),
           "database": ("active_connections","connections"), "access": ("privileged_accounts","accounts")}
KINDS = {"backup","objective","capacity",*SIGNALS}


def criterion(source):
    public = {k:v for k,v in source.items() if k not in ("origin","credential_env")}
    public["connection_key"] = hashlib.sha256(source["origin"].encode()).hexdigest()
    return json.dumps(public,sort_keys=True)


def integer(value, low, high):
    require(type(value) is int and low <= value <= high)
    return value


def number(value):
    require(type(value) in (float,int) and 0 <= value <= 1e300)
    return value


def fields(source):
    kind = source["kind"]
    identifier(source["owner"])
    identifier(source["resource"])
    extra = {"owner","resource"}
    if kind == "backup":
        require(re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d",source["deadline"]))
        integer(source["max_output_minutes"],1,10080)
        return extra | {"deadline","max_output_minutes"}
    if kind in ("objective","capacity"):
        integer(source["bucket_minutes"],1,1440)
        integer(source["buckets"],2,96)
        if kind == "objective":
            require(0 < number(source["target_percent"]) < 100)
            extra.add("target_percent")
        else:
            require(re.fullmatch(r"[A-Za-z][A-Za-z0-9/%_-]{0,30}",source["unit"]))
            extra.add("unit")
        return extra | {"bucket_minutes","buckets"}
    number(source["threshold"])
    require(source["condition"] in ("at-most","at-least"))
    return extra | {"condition","threshold"}


def window(s, until):
    if s["kind"] == "backup":
        hour,minute = map(int,s["deadline"].split(":"))
        due = until.replace(hour=hour,minute=minute,second=0,microsecond=0)
        if until < due:
            due -= timedelta(days=1)
        return due.replace(hour=0,minute=0),until,due
    if s["kind"] in ("objective","capacity"):
        seconds = s["bucket_minutes"]*60
        end = until.fromtimestamp(int(until.timestamp())//seconds*seconds,until.tzinfo)
        return end-timedelta(seconds=seconds*s["buckets"]),end,None
    return until,until,None


def backup(s, data, obs, start, due, until):
    obs.update(deadline=due.isoformat(),expected_run=due.date().isoformat(),max_output_minutes=s["max_output_minutes"],
               recovery="Successful scheduled completion with sufficiently recent output")
    require(data["expected_run"] == obs["expected_run"])
    completion = utc(data["completed"]) if data["completed"] is not None else None
    output = utc(data["output"]) if data["output"] is not None else None
    end = utc(obs["end"])
    require(not completion or start <= completion <= end)
    require(not output or completion and output <= completion)
    obs.update(completed=completion.isoformat() if completion else None,output=output.isoformat() if output else None)
    if not data["complete"] or utc(obs["start"]) > start or end < due or end < utc(obs["observed"]):
        obs["coverage"]="partial"
        return "unknown","Incomplete scheduled job history"
    if not completion:
        return "actionable","Missed deadline"
    if not output:
        return "unknown","Missing output timestamp"
    if until-output > timedelta(minutes=s["max_output_minutes"]):
        return "actionable","Stale output"
    return "healthy","Late completion with fresh output" if completion > due else "On-time completion with fresh output"


def series(s, data, obs, start, end):
    count = s["buckets"]
    step = timedelta(minutes=s["bucket_minutes"])
    expected = {start+step*i for i in range(1,count+1)}
    values = {}
    require(isinstance(data["buckets"],list) and len(data["buckets"]) <= count)
    for b in data["buckets"]:
        at = utc(b["end"])
        require(at in expected and at not in values)
        if s["kind"] == "capacity":
            values[at] = number(b["value"])
        else:
            eligible = integer(b["eligible"],0,2**53)
            values[at] = (integer(b["successful"],0,eligible),eligible)
    obs.update(minimum_buckets=count,covered_buckets=len(values),bucket_minutes=s["bucket_minutes"],
               window_start=start.isoformat(),window_end=end.isoformat())
    if s["kind"]=="objective":
        obs.update(target_percent=s["target_percent"],unit="percent",recovery="Complete window meeting target")
    else:
        obs.update(unit=s["unit"]+"/hour")
    if set(values)!=expected or not data["complete"] or utc(obs["start"])>start or utc(obs["end"])<end:
        obs["coverage"]="partial"
        return "unknown","Insufficient history"
    if s["kind"]=="objective":
        good,total = map(sum,zip(*values.values()))
        obs.update(successful=good,eligible=total)
        if total==0:
            return "unknown","No eligible requests"
        attainment=100*good/total
        burn=(total-good)/total/(1-s["target_percent"]/100)
        obs.update(attainment_percent=attainment,burn=round(burn,10))
        if attainment<s["target_percent"]:
            return "actionable","Success target missed"
        return "healthy","Success target met"
    ordered = [values[k] for k in sorted(values)]
    slope = (ordered[-1]-ordered[0])/((count-1)*step.total_seconds()/3600)
    require(math.isfinite(slope))
    obs.update(first=ordered[0],last=ordered[-1],slope_per_hour=slope)
    return "healthy","Observed capacity trend"


def observe(s,scope,until,get):
    scope = dict(scope,resource=s["resource"])
    start,end,due = window(s,until)
    params = dict(scope,kind=s["kind"],since=start.isoformat(),until=end.isoformat())
    if due:
        params.update(expected_run=due.date().isoformat(),deadline=due.isoformat())
    elif s["kind"] in ("objective","capacity"):
        params["bucket_minutes"]=s["bucket_minutes"]
    data = get(s["origin"]+"/v1/operations?"+urlencode(params),s)
    require(data["scope"]==scope and data["kind"]==s["kind"] and type(data["complete"]) is bool)
    observed, left, right = (utc(data[k]) for k in ("observed_at","start","end"))
    require(left<=right<=observed<=until)
    obs = dict(observed=observed.isoformat(),start=left.isoformat(),end=right.isoformat(),
               coverage="complete" if data["complete"] else "partial",owner=s["owner"],resource=s["resource"])
    if s["kind"]=="backup":
        state,reason=backup(s,data,obs,start,due,until)
    elif s["kind"] in ("objective","capacity"):
        state,reason=series(s,data,obs,start,end)
    else:
        name,unit=SIGNALS[s["kind"]]
        require(data["name"]==name and data["unit"]==unit and right==observed)
        value=number(data["value"])
        ok=value<=s["threshold"] if s["condition"]=="at-most" else value>=s["threshold"]
        obs.update(name=name,unit=unit,value=value,threshold=s["threshold"],condition=s["condition"],
                   recovery="Fresh measurement within declared threshold")
        state,reason=("healthy","Within threshold") if ok else ("actionable","Outside threshold")
        if not data["complete"]:
            state,reason="unknown","Incomplete observation"
    obs.update(state=state,reason=reason)
    return obs


def describe(obs):
    if "deadline" in obs:
        return (f"Due {obs['deadline']}, completed {obs['completed'] or 'no successful run'}. "
                f"Newest output {obs['output'] or 'unknown'}, maximum age {obs['max_output_minutes']} minutes.")
    if "minimum_buckets" in obs:
        coverage=(f"{obs['window_start']} to {obs['window_end']} UTC. {obs['covered_buckets']} of "
                  f"{obs['minimum_buckets']} required {obs['bucket_minutes']}-minute buckets.")
        if "target_percent" in obs:
            value=(f"{obs['attainment_percent']:g}% attainment, {obs['burn']:g}× budget burn. "
                   if "burn" in obs else "Attainment and burn unknown. ")
            return f"{obs['target_percent']:g}% success target. "+value+coverage
        value=f"{obs['slope_per_hour']:+g} {obs['unit']}" if "slope_per_hour" in obs else f"Trend unknown ({obs['unit']})"
        return value+". "+coverage
    return f"{obs['name']} {obs['value']:g} {obs['unit']}. Required {obs['condition']} {obs['threshold']:g} {obs['unit']}."
