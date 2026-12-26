"""Project-authorized service registry and append-only on-demand observations."""
import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta, timezone
from http.client import HTTPException
from urllib.parse import parse_qs
from uuid import uuid4

from . import monitoring, sre, incidents, schedules
from .payload import identifier
from .store import Denied, transaction
from .web import h, page

SCHEMA = """
CREATE TABLE IF NOT EXISTS deployments(
 id TEXT PRIMARY KEY,w TEXT,p TEXT,service TEXT,environment TEXT,digest TEXT,revision TEXT,
 report TEXT REFERENCES reports(id),registered TEXT,sources TEXT,current INTEGER,
 FOREIGN KEY(w,p) REFERENCES projects(w,p));
CREATE UNIQUE INDEX IF NOT EXISTS current_deployment ON deployments(w,p,service,environment) WHERE current=1;
CREATE TABLE IF NOT EXISTS observations(
 seq INTEGER PRIMARY KEY,deployment TEXT REFERENCES deployments(id),source TEXT,result TEXT);
CREATE INDEX IF NOT EXISTS service_observations ON observations(deployment,source,seq);
"""


class Sentinel:
    def __init__(self, team, *, clock=None, get=None):
        self.team = team
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.get = get or monitoring.get_json
        with transaction(team.path) as db:
            db.executescript(SCHEMA + incidents.SCHEMA + schedules.SCHEMA)

    def register(self, token, config):
        with transaction(self.team.path) as db:
            w,p = config["workspace"],config["project"]
            self.team.access(db,token,w,p,("owner",))
            monitoring.require(set(config)-{"alert_route"} == {"workspace","project","service","environment","digest","commit","report","sources"})
            name, env = identifier(config["service"]), identifier(config["environment"])
            digest, commit, rid = config["digest"], config["commit"], config["report"]
            monitoring.require(re.fullmatch(r"sha256:[0-9a-f]{64}",digest) and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})",commit))
            if rid is not None:
                row,_ = self.team.record(db,token,rid)
                monitoring.require((row["w"],row["p"]) == (w,p) and json.loads(row["body"])["revision"] == commit)
                previous = db.execute("SELECT 1 FROM deployments WHERE w=? AND p=? AND service=? AND environment=? "
                                      "AND report=? AND digest!=?",(w,p,name,env,rid,digest)).fetchone()
                if previous:
                    raise ValueError("This scan is already associated with another artifact in this service environment.")
            monitoring.require(isinstance(config["sources"],list) and 0 <= len(config["sources"]) <= 8)
            sources = [monitoring.configure(s) for s in config["sources"]]
            monitoring.require(len({s["id"] for s in sources}) == len(sources))
            scoped=[(s["kind"],s["resource"]) for s in sources if s["kind"] in sre.KINDS]
            monitoring.require(len(scoped)==len(set(scoped)))
            deployment = uuid4().hex
            db.execute("UPDATE deployments SET current=0 WHERE w=? AND p=? AND service=? AND environment=?",
                       (w,p,name,env))
            db.execute("INSERT INTO deployments VALUES(?,?,?,?,?,?,?,?,?,?,1)",
                       (deployment,w,p,name,env,digest,commit,rid,self.clock().isoformat(),json.dumps(sources)))
            incidents.bind(db,deployment,w,p,config.get("alert_route"))
            return deployment

    def listing(self,token):
        with transaction(self.team.path) as db:
            actor = self.team.authenticate(db,token)
            rows = db.execute("SELECT d.* FROM deployments d JOIN members m USING(w,p) WHERE actor=? AND role!='revoked' "
                              "AND current=1 ORDER BY w,p,service,environment",(actor,))
            return "".join(f'<li><a href="/s/{r["id"]}">{h(r["w"])}/{h(r["p"])} · {h(r["service"])} '
                           f'({h(r["environment"])})</a></li>' for r in rows)

    def sample(self,row,source,old,scan_id,get):
        since = monitoring.utc(old.get("cursor",row["registered"]))
        until = self.clock()
        result = dict(service=row["service"],environment=row["environment"],digest=row["digest"],
                      commit=row["revision"],deployment=row["id"],report=row["report"],source=source["id"],
                      kind=source["kind"],requested_from=since.isoformat(),requested_to=until.isoformat(),
                      gaps=list(old.get("gaps",[])),cursor=since.isoformat())
        result["scan"] = scan_id
        try:
            result["observation"] = monitoring.observe(source,row["service"],row["environment"],row["digest"],
                                                        since,until,get)
            obs = result["observation"]
            result["freshness"] = "fresh" if until-monitoring.utc(obs["observed"]) <= timedelta(minutes=5) else "stale"
            if source["kind"] == "alert-history":
                start = monitoring.utc(obs["start"])
                if start > since:
                    result["gaps"].append([since.isoformat(),obs["start"]])
                result["cursor"] = obs["end"]
            result["outcome"] = "success"
        except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError,
                ArithmeticError, HTTPException) as error:
            result["reason"] = str(error) if isinstance(error,monitoring.SourceFailure) else "Unavailable or malformed source response."
            result["observation"] = None if old.get("sample_key") else old.get("observation")
            result.update(outcome="fetch failed",freshness="stale" if result["observation"] else "unavailable")
        result["fetched"] = self.clock().isoformat()
        if source["kind"] in sre.KINDS:
            result["criterion"] = sre.criterion(source)
            result.update(owner=source["owner"],resource=source["resource"])
            result["assessment"] = (result["observation"]["state"] if result["freshness"]=="fresh" else "unknown")
        return result

    def read(self,token,id,*,fetch=False,test=None):
        with transaction(self.team.path) as db:
            row = db.execute("SELECT * FROM deployments WHERE id=?",(id,)).fetchone()
            if row is None:
                raise Denied("Service unavailable.")
            self.team.access(db,token,row["w"],row["p"],("owner",) if test else ("owner","reviewer","uploader"))
            schedules.expire(db,self.clock())
            sources = json.loads(row["sources"])
            if test:
                sources = [s for s in sources if s["id"] == test]
                monitoring.require(len(sources)==1 and row["current"])
            scan_id = (db.execute("SELECT source FROM reports WHERE id=?",(row["report"],)).fetchone()[0]
                       if row["report"] else None)
        results = []
        for source in sources:
            roles = ("owner",) if test else ("owner","reviewer","uploader")
            with transaction(self.team.path) as db:
                self.team.access(db,token,row["w"],row["p"],roles)
                current = schedules.deployment(db,id)
                prev = db.execute("SELECT seq,result FROM observations WHERE deployment=? AND source=? ORDER BY seq DESC LIMIT 1",
                                  (id,source["id"])).fetchone()
                old = json.loads(prev["result"]) if prev else {}
                if not (fetch or test) or not current["current"] or source not in json.loads(current["sources"]):
                    if old:
                        results.append(old)
                    continue
            result = self.sample(row,source,old,scan_id,self.get)
            with transaction(self.team.path) as db:
                self.team.access(db,token,row["w"],row["p"],roles)
                current = schedules.deployment(db,id)
                if not current["current"] or source not in json.loads(current["sources"]):
                    raise ValueError("Connection or deployment changed. Reopen the service.")
                latest = db.execute("SELECT max(seq) FROM observations WHERE deployment=? AND source=?",
                                    (id,source["id"])).fetchone()[0]
                if not test and latest != (prev["seq"] if prev else None):
                    # A concurrent refresh advanced the history cursor. Return its committed evidence.
                    result = json.loads(db.execute("SELECT result FROM observations WHERE seq=?", (latest,)).fetchone()[0])
                elif not test:
                    insert=db.execute("INSERT INTO observations(deployment,source,result) VALUES(?,?,?)",(id,source["id"],json.dumps(result)))
                    if source["kind"] in sre.KINDS:
                        incidents.record(db,row,source,result,insert.lastrowid)
                results.append(result)
        with transaction(self.team.path) as db:
            self.team.access(db,token,row["w"],row["p"])
            events = db.execute("SELECT result FROM observations WHERE deployment=? ORDER BY seq DESC LIMIT 100",(id,))
            return dict(row),results,[json.loads(e[0]) for e in events]

    def health(self,db,d):
        """Summarize stored observations only. Unobserved or stale sources are explicit."""
        sources=json.loads(d["sources"])
        conditions=[]
        for source in sources:
            latest=db.execute("SELECT result FROM observations WHERE deployment=? AND source=? ORDER BY seq DESC LIMIT 1",
                              (d["id"],source["id"])).fetchone()
            if not latest:
                conditions.append("unobserved")
                continue
            result=json.loads(latest[0])
            observation=result.get("observation")
            if result["outcome"]!="success" or not observation:
                conditions.append("unavailable")
            elif self.clock()-monitoring.utc(observation["observed"])>timedelta(minutes=5):
                conditions.append("stale")
            elif source["kind"]=="active-alerts" and observation.get("alerts"):
                conditions.append("alerts firing")
            else:
                conditions.append(result.get("assessment") or result["freshness"])
        stamp=db.execute("""SELECT MAX(json_extract(result,'$.observation.observed')) FROM observations
                            WHERE deployment=? AND json_extract(result,'$.outcome')='success'""",(d["id"],)).fetchone()[0]
        healthy=db.execute("""SELECT MAX(json_extract(result,'$.observation.observed')) FROM observations
                             WHERE deployment=? AND json_extract(result,'$.assessment')='healthy'""",(d["id"],)).fetchone()[0]
        retained=db.execute("""SELECT MAX(observed) FROM samples JOIN schedules ON schedules.id=samples.schedule
                               WHERE deployment=? AND observed IS NOT NULL AND delivered IS NOT NULL""",(d["id"],)).fetchone()[0]
        stamp=max(filter(None,(stamp,retained)),default=None)
        open_rows=db.execute("""SELECT id,resource,owner FROM incidents WHERE w=? AND p=? AND service=? AND environment=?
                                AND closed_time IS NULL ORDER BY opened""",(d["w"],d["p"],d["service"],d["environment"])).fetchall()
        owners=sorted({s["owner"] for s in sources if s.get("owner")} | {r["owner"] for r in open_rows if r["owner"]})
        links=" · ".join(f'<a href="/i/{r["id"]}">{h(r["resource"])} · {h(r["owner"])}</a>' for r in open_rows)
        def timestamp(value):
            return (monitoring.utc(value).strftime("%d %b %Y · %H:%M UTC")
                    if value else "Unknown")

        fields = [
            ("Health", h(", ".join(dict.fromkeys(conditions)) or "unobserved")),
            ("Last successful observation", timestamp(stamp)),
            ("Last assessed healthy", timestamp(healthy)),
            ("Owner", h(", ".join(owners) or "unassigned")),
            ("Open incidents", f"{len(open_rows)} {links}"),
        ]
        return '<dl class="health-grid">' + "".join(
            f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label,value in fields
        ) + "</dl>"

    def route(self,token,id,suffix,method,env,origin):
        csrf = hmac.new(token.encode(),("refresh/"+id).encode(),hashlib.sha256).hexdigest()
        if suffix == "/refresh" and method == "POST":
            length = int(env.get("CONTENT_LENGTH") or 0)
            monitoring.require(0 < length <= 200)
            fields = parse_qs(env["wsgi.input"].read(length).decode())
            if env.get("HTTP_ORIGIN",origin)!=origin or not hmac.compare_digest(fields.get("csrf",[""])[0],csrf):
                raise Denied("Refresh confirmation unavailable.")
        elif method != "GET" or suffix not in (None,"/saved"):
            raise ValueError("Unsupported service operation.")
        d,results,history = self.read(token,id,fetch=suffix!="/saved")
        if suffix!="/saved" and d["current"]:
            incidents.dispatch(self.team,token,d,self.clock)
        link = f'<a href="/r/{d["report"]}">{h(d["report"])}</a>' if d["report"] else "unknown association"
        with transaction(self.team.path) as db:
            self.team.access(db,token,d["w"],d["p"])
            health=self.health(db,d)
        saved = suffix == "/saved"
        text = f'<div class="monitor"><p class="context">{h(d["w"])} / {h(d["p"])} · {h(d["environment"])}</p>'
        if saved:
            text += '<p>Showing stored readings. Refresh collects a new observation.</p>' if d["current"] else '<p>Showing stored readings for a superseded deployment.</p>'
        text += '<div class="actions">'
        if not saved:
            text += f'<a href="/s/{id}/saved">Saved evidence</a>'
        metadata=(f'<details><summary>Deployment identifiers and scan</summary><p>Artifact <code>{h(d["digest"])}</code>'
                  f'<br>Commit <code>{h(d["revision"])}</code><br>Shared scan {link}</p></details>')
        text += f'<a href="/s/{id}/connections">Connect monitoring endpoint</a><a href="/s/{id}/schedules">Collection schedules</a>'
        if d["current"]:
            text += (f'<form method="post" action="/s/{id}/refresh"><input type="hidden" name="csrf" '
                     f'value="{csrf}"><button>Refresh</button></form>')
        else:
            text += '<p>Superseded deployment</p>'
        text += "</div>" + health
        cards = []
        for r in results:
            obs = r["observation"]
            old = obs and self.clock()-monitoring.utc(obs["observed"]) > timedelta(minutes=5)
            attention = old or r["freshness"] != "fresh" or r["outcome"] != "success"
            card = (f'<section><p class="source-kind">{h(r["kind"])}</p><h3>{h(r["source"])}</h3>'
                    f'<span class="status{" attention" if attention else ""}">{h(r["freshness"])} at fetch'
                    f' · {h(r["outcome"])}</span>')
            if r.get("reason"):
                card += f'<p>{h(r["reason"])}</p>'
            if old:
                card += '<p>Observation older than five minutes</p>'
            if not obs:
                card += '<p class="reading">No reading</p>'
            elif "assessment" in r:
                card += (f'<p class="reading">{h(r["assessment"])}</p><p>{h(r["resource"])} · owner {h(r["owner"])}</p>'
                         f'<p>{h(obs["reason"])}</p><p>{h(sre.describe(obs))}</p>')
            elif "value" in obs:
                card += (f'<p class="reading" aria-label="{h(obs["name"])} {h(obs["value"])} {h(obs["unit"])}">'
                         f'{h(obs["value"])} {h(obs["unit"])}</p><p>{h(obs["name"])}</p>')
            else:
                card += f'<p class="reading">{len(obs["alerts"])} alert events</p>'
                if obs["alerts"]:
                    card += "<ul>"+"".join(f'<li>{h(e["name"])} · {h(e["state"])} · {h(e["at"])}</li>' for e in obs["alerts"])+"</ul>"
                else:
                    card += "<p>No alerts in the returned coverage.</p>"
            card += f'<details><summary>Observation details</summary><p>Fetched {h(r["fetched"])}</p>'
            if obs:
                card += f'<p>Observed {h(obs["observed"])} · {h(obs["coverage"])} · {h(obs["start"])} to {h(obs["end"])}</p>'
                if "assessment" in r:
                    card += f'<pre>{h(json.dumps(obs,indent=2))}</pre>'
            card += "</details>"
            if r["kind"] == "alert-history":
                for start,end in r["gaps"]:
                    card += f'<p>History gap {h(start)} to {h(end)}</p>'
                if monitoring.utc(r["cursor"]) < monitoring.utc(r["requested_to"]):
                    card += f'<p>History uncovered {h(r["cursor"])} to {h(r["requested_to"])}</p>'
            cards.append(card + "</section>")
        sources = ('<h2>Latest readings</h2><div class="sources">' + "".join(cards) + '</div>') if cards else ""
        if not saved:
            text += sources
        if history:
            rows = []
            labels = ("Source", "Reading", "Observed at", "Fetch result", "Fetched at")
            for event in history:
                obs = event.get("observation") or {}
                if "value" in obs:
                    reading = f'{obs["value"]} {obs.get("unit", "")}'.strip()
                elif "alerts" in obs:
                    reading = f'{len(obs["alerts"])} alert events'
                else:
                    reading = event.get("assessment") or obs.get("state") or "No reading"
                values = (event["source"], reading, obs.get("observed") or "—", event["outcome"], event["fetched"])
                rows.append("<tr>" + "".join(
                    f'<td data-label="{label}">{h(value)}</td>' for label,value in zip(labels,values)
                ) + "</tr>")
            def history_table(records, caption):
                headings = "".join(f'<th scope="col">{label}</th>' for label in labels)
                return (f'<div class="history-table"><table><caption>{caption}</caption>'
                        f'<thead><tr>{headings}</tr></thead><tbody>{"".join(records)}</tbody></table></div>')

            table = history_table(rows[:5], "Most recent readings, newest first")
            if len(rows) > 5:
                table += (f'<details><summary>Show {len(rows)-5} earlier records</summary>'
                          + history_table(rows[5:], "Earlier readings, newest first") + "</details>")
            if saved:
                text += ('<section><h2>Observation history</h2>' + table +
                         '<details><summary>Full observation records</summary><pre>' +
                         h(json.dumps(history, indent=2)) + '</pre></details></section>')
            else:
                text += '<details><summary>Recent saved observations</summary>' + table + '</details>'
        elif saved:
            text += '<p>No observations have been saved for this deployment yet.</p>'
        if saved:
            text += sources
        text += metadata + incidents.links(self.team,token,d,closed_only=True) + "</div>"
        title = ("Saved evidence · " if saved else "SENTINEL · ") + d["service"]
        return "200 OK","text/html",page(title,text)
