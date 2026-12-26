"""Private scan intake, saved evidence and explicit outbound previews."""
import json
import re
import secrets
from tempfile import TemporaryDirectory
from pathlib import Path
from urllib.parse import parse_qs, urlencode

from prism import findings, policy, service
from prism.advice import providers
from prism.contracts.report import PRIORITIES
from prism.infra.review import describe as describe_infrastructure
from prism.scan.coordinator import CHECK_IDS, selection
from prism.storage import triage
from prism.team import payload
from prism.team.recovery.views import redirect
from prism.team.store import Denied, transaction
from prism.team.web import h
from .device_input import receive
from .workspace import field, form, html, read_form


def hidden(name,value):
    return f'<input type="hidden" name="{h(name)}" value="{h(value)}">'


def options(values):
    return "".join(f'<option>{h(v)}</option>' for v in values)


def pretty(value):
    return "<pre>"+h(json.dumps(value,indent=2,ensure_ascii=False))+"</pre>"


def coverage_summary(reasons):
    # Translate recurring scanner diagnostics; preserve unfamiliar messages verbatim in the details.
    patterns = (
        ("looks like a templated deployment manifest", "Deployment templates were not rendered."),
        ("no PRISM SAST rules for ", None),
        ("could not fully analyze this file: Syntax error", "Semgrep could not parse some source files."),
        ("Trivy did not report assessed package versions", "Trivy did not report assessed package versions."),
        ("could not be resolved by Trivy", "Trivy could not resolve dependencies for some manifests."),
        ("is not accessible (private, missing or offline registry)", "Referenced container images were inaccessible."),
        ("without an image name", "Compose builds did not identify their final images."),
        ("names no authorized local test target", "Services have no authorized local runtime target."),
        ("uses matrix strategy", "taudit could not fully analyze matrix jobs."),
    )
    summaries = []
    for reason in reasons:
        for fragment, text in patterns:
            if fragment in reason:
                summary = text or reason.split(";", 1)[0]
                break
        else:
            summary = reason if len(reason) <= 160 else reason[:157] + "…"
        if summary not in summaries:
            summaries.append(summary)
        if len(summaries) == 3:
            break
    return " ".join(summaries)


def progress_callback(env,data):
    state={"id":field(data,"scan_request"),"stage":"Discovering targets"}
    env["prism.session"]["scan_progress"]=state
    def update(check):
        state["stage"]="Running "+check
    return update


def completed_scan(env,report,data):
    key=field(data,"verify")
    location="/scans/"+report["run_id"]+("?"+urlencode({"verify":key}) if key else "")
    if env.get("HTTP_ACCEPT")=="application/json":
        return "200 OK","application/json",json.dumps({"location":location}).encode()
    return redirect(location)


def intake(site,env,token):
    infra = env["PATH_INFO"]=="/infrastructure"
    csrf=env["prism.session"]["csrf"]
    ci = not infra and field(parse_qs(env.get("QUERY_STRING","")), "stage") == "ci"
    cfg = env["prism.session"].get("blackbox", {})
    if env["REQUEST_METHOD"]=="POST":
        with TemporaryDirectory(prefix="prism-device-") as directory:
            uploaded = None
            if env.get("CONTENT_TYPE", "").startswith("multipart/form-data"):
                data, uploaded = receive(env, csrf, Path(directory))
            else:
                data = read_form(env, csrf)
            source = uploaded or field(data, "source").strip()
            if not source: raise ValueError("Select a folder or file from your device, or enter its local path.")
            checks=data.get("checks",[])
            if not infra and not checks: raise ValueError("Select at least one check.")
            policy_input=field(data,"policy") or None
            baseline_id=field(data,"baseline") or None
            if baseline_id and field(data,"use-baseline-policy")=="yes" and not policy_input:
                policy_input=(service.read(baseline_id).get("policy") or {}).get("document")
            report=service.scan(source,infrastructure=infra,progress=progress_callback(env,data),checks=None if infra else checks,
                                policy=policy_input, environment=field(data,"environment") or None,
                                baseline_run_id=field(data,"baseline") or None,snapshot=field(data,"snapshot") or None,
                                inventory_config=field(data,"inventory") or None, device_upload=uploaded is not None)
            return completed_scan(env,report,data)
    source_value = ""
    previous = field(parse_qs(env.get("QUERY_STRING", "")), "from")
    baseline=field(parse_qs(env.get("QUERY_STRING","")), "baseline")
    original=service.read(baseline) if baseline else {}
    if ci and previous:
        prior_input = service.read(previous)["project"].get("input", {})
        if not prior_input.get("device_upload") and not prior_input.get("path_redacted"):
            source_value = prior_input.get("path") or ""
    inputs = '<div class="pickers">' 
    for name, label, attrs in (("folder","Choose folder","webkitdirectory multiple"),
                               ("zip","Choose ZIP",'accept=".zip"'),
                               ("manifest","Choose plan or manifest",'accept=".json,.yaml,.yml"')):
        if name != "manifest" or infra:
            inputs += f'<label class="pick"><input type="file" name="{name}" {attrs}>{label}</label>'
    inputs += ('</div><p id="selection" role="status">No device input selected.</p>'
               '<p>Or enter a path on the scanner computer</p><label>Local folder, ZIP or file path <input name="source" size="48" autocomplete="off" value="'+h(source_value)+'"></label>')
    if not infra:
        choices = ("gha.permissions", "gha.references", "pipelines.taudit") if ci else tuple(c for c in CHECK_IDS if c != "pipelines.trial")
        selected={c["id"] for c in original.get("checks",[])} if original else set(choices if ci else selection())
        from .readiness import inspect
        readiness=inspect((*choices,"pipelines.trial") if ci or "pipelines.trial" in selected else choices)
        inputs+='<fieldset><legend>Checks to run</legend>'+''.join(
            f'<label><input type="checkbox" name="checks" value="{c}" '+('checked' if c in selected else '')+f'> {c} · {h(readiness[c])}</label>'
            for c in choices)+'</fieldset>'
        inputs+='<button id="verify-tools" type="button" hidden>Verify selected tools</button><p id="tool-result" role="status"></p>'
        if ci or "pipelines.trial" in selected:
            inputs += ('<label><input type="checkbox" name="checks" value="pipelines.trial"> Run supported Bash jobs in local Docker · '+h(readiness["pipelines.trial"])+'</label>'
                       '<p>Use a trusted project. The trial executes independent GitHub Actions shell jobs in disposable, offline Ubuntu containers. '
                       'Initial checkout uses scanned files. Install the matching local image (ubuntu:22.04 or ubuntu:24.04) first. '
                       'Hosted actions, secrets, matrices and other runner features require provider verification.</p>')
    inputs+=('<details open>' if baseline else '<details>')+'<summary>Policy, environment and baseline</summary>'
    saved_policy=original.get("policy") or {}
    if saved_policy:
        inputs+='<label><input type="checkbox" checked name="use-baseline-policy" value="yes"> Reuse saved baseline policy</label>'
    for name,label in (("policy","Local policy JSON path"),("environment","Target environment"),("snapshot","Required snapshot SHA-256")):
        inputs+=f'<label>{label} <input name="{name}" value="{h(saved_policy.get("environment","") if name=="environment" else "")}"></label>'
    inputs+='<label>Baseline <select name="baseline"><option value="">No baseline</option>'+''.join(
        f'<option value="{r["run_id"]}" '+('selected' if r["run_id"]==baseline else '')+f'>{h(r["created"])} · {h(r["decision"])} · {r["run_id"]}</option>'
        for r in service.list_runs())+'</select></label></details>'
    inputs+=hidden("verify",field(parse_qs(env.get("QUERY_STRING","")),"verify"))
    if infra: inputs+='<label>Read-only inventory configuration (optional) <input name="inventory"></label>'
    title="Infrastructure" if infra else "Scans"
    body='<section><h2>Review a local input</h2><p>Select from your device, then run the scan. A local path can be reopened for verification. For an upload, select the corrected folder or ZIP again. PRISM compares it with the saved baseline before verifying fixes.</p>'+'<form method="post" enctype="multipart/form-data">'+hidden("csrf",csrf)+hidden("scan_request",secrets.token_hex(16))+inputs+'<p>Unavailable checks leave partial coverage. Run the remaining checks now or correct the prerequisites first.</p><button>Run scan</button></form>'+'</section>'
    if not infra:
        dest = f'Team review · {h(cfg["origin"])} · {h(cfg["workspace"])}/{h(cfg["project"])}' if cfg.get("mode") == "team" else "Private on this computer"
        body = f'<p>{dest} · <a href="/blackbox/setup">Change setup</a></p>' + body
        if cfg.get("provider"):
            body=f'<p>Advice model {h(cfg["provider"])} / {h(cfg["model"])}. '+("Session key set." if cfg.get("key") else "Using the provider environment variable. Re-enter a session key in setup if needed.")+"</p>"+body
        if ci:
            title = "CI/CD checks and local trial"
    if infra: body+='<section><h2>Shared infrastructure reviews</h2>'+site.index("/infrastructure",env,token)+'</section>'
    return html(title,body+"<h2>Saved private scans</h2>"+site.local_history())


def consent(site,env,token,r,data):
    sess=env["prism.session"]
    rid=r["run_id"]
    verb=field(data,"verb")
    project=env.get("prism.project")
    if verb=="cancel":
        sess.pop("preview",None)
        return redirect("/scans/"+rid)
    sharing=verb in ("share-preview","upload")
    if sharing:
        if not token or not project or project["role"] not in ("owner","uploader"):
            raise Denied("Sharing requires an uploader or owner project grant.")
        raw=payload.preview(rid,project["w"],project["p"],project["repo"],finding=field(data,"finding") or None,owner=field(data,"owner"))
        target=f'{site.url} · {project["w"]}/{project["p"]} · {project["repo"]}'
        fingerprint=payload.approval(site.url,raw)
    else:
        provider,model=field(data,"provider"),field(data,"model")
        selected = field(data, "finding")
        if selected:
            item = next((x for x in findings.items(r) if x.get("key") == selected), None)
            if not item:
                raise ValueError("The selected finding is unavailable.")
            keys = set(item.get("members") or [selected])
            r = {**r, "findings": [f for f in r["findings"] if f.get("key") in keys]}
            if not r["findings"]:
                raise ValueError("This finding has no matching source evidence.")
        body=providers.request_body(r,provider,model)
        raw=json.dumps(body).encode()
        target=providers._endpoint(provider)
        fingerprint=providers.approval_token(body)
    binding=(rid,"upload" if sharing else "send",target,fingerprint,env.get("prism.context"),field(data,"finding"))
    if verb.endswith("-preview"):
        nonce=secrets.token_urlsafe(24)
        sess["preview"]=(nonce,binding)
        controls=hidden("verb",binding[1])+hidden("nonce",nonce)
        if sharing: controls+=hidden("finding",field(data,"finding"))+hidden("owner",field(data,"owner"))
        if not sharing: controls+=hidden("provider",provider)+hidden("model",model)+hidden("finding",selected)
        audience=""
        if sharing:
            with transaction(site.team.path) as db:
                site.team.access(db,token,project["w"],project["p"])
                names=db.execute("SELECT actor FROM members WHERE w=? AND p=? AND role!='revoked' ORDER BY actor",
                                 (project["w"],project["p"]))
                audience="<p>Project members with access: "+", ".join(h(row[0]) for row in names)+"</p>"
        return html(("Finding handoff preview" if field(data,"finding") else "Sharing preview") if sharing else "Advice preview",
                    f'<p>Destination {h(target)}</p>{audience}<pre>{h(raw.decode())}</pre>'+
                    form(sess["csrf"],controls,"Approve and share" if sharing else "Approve and send")+
                    form(sess["csrf"],hidden("verb","cancel"),"Cancel"))
    if sess.pop("preview",None)!=(field(data,"nonce"),binding):
        raise ValueError("The preview or destination changed. Open a fresh preview.")
    if sharing: return redirect("/r/"+site.team.upload(token,raw))
    cfg = sess.get("blackbox", {})
    key = cfg.get("key") if cfg.get("provider") == provider else None
    return html("Advice response",f'<p>{h(providers.recommend(r,provider,model,fingerprint,session_key=key))}</p><a href="/scans/{rid}">Return to scan</a>')


def route(site,env,token):
    path,method=env["PATH_INFO"],env["REQUEST_METHOD"]
    if path in ("/scans","/infrastructure"):
        return intake(site,env,token)
    match=re.fullmatch("/scans/([0-9a-f]{32})(/findings.csv|/findings.json)?",path)
    if not match: raise ValueError("Unknown private scan.")
    rid,download=match.groups()
    r=service.read(rid)
    items=findings.items(r)
    project_id=r["project"].get("id")
    label_error = ""
    try:
        labels = triage.load(project_id) if project_id else {}
    except triage.TriageError as error:
        labels = {}
        label_error = str(error)
    csrf=env["prism.session"]["csrf"]
    if method=="POST":
        data=read_form(env,csrf)
        verb=field(data,"verb")
        if verb in ("remote-preview", "remote-upload"):
            from .blackbox import remote_review
            return remote_review(env, rid, data)
        if verb=="rerun":
            return completed_scan(env,service.rerun(rid,progress=progress_callback(env,data)),data)
        if verb=="triage":
            entry=next((e for e in items if e.get("key")==field(data,"key")),None)
            if not entry or not project_id: raise ValueError("Unknown review item.")
            findings.set_status(project_id,[entry],field(data,"status"),field(data,"note"))
            params=parse_qs(field(data,"view") or env.get("QUERY_STRING",""))
            view={k:v for k,v in params.items() if k in ("priority","check","status","hide","sort","search","page","image","package")}
            view["item"]=[str(items.index(entry)+1)]
            return redirect(path+"?"+urlencode(view,doseq=True)+"#issue-detail")
        if verb in ("share-preview","upload","advice-preview","send","cancel"):
            try: return consent(site,env,token,r,data)
            except providers.AdviceError as error: raise ValueError(str(error)) from error
        raise ValueError("Unknown scan action.")
    query=parse_qs(env.get("QUERY_STRING",""))
    sort = field(query,"sort") or "priority"
    shown=findings.select(items,labels,priorities=query.get("priority",[]),checks=query.get("check",[]),
                          statuses=query.get("status",[]),hide=query.get("hide",[]),search=field(query,"search"),sort=sort)
    package=field(query,"package")
    if package:
        shown=[pair for pair in shown if pair[1].get("package")==package]
    image=field(query,"image")
    if image:
        shown=[pair for pair in shown if pair[1].get("image")==image]
    if download:
        rows=findings.export_rows(shown,labels)
        csv=download.endswith(".csv")
        raw=(findings.to_csv(rows) if csv else json.dumps(rows,indent=2)).encode()
        return "200 OK","text/csv" if csv else "application/json",raw,[("Content-Disposition",f'attachment; filename="{rid}-{download[1:]}"')]
    out=[f'<section><h2 class="decision {h(r["decision"])}">{h(r["decision"])}</h2><p>{h(r["decision_rationale"])}</p>'
         f'<p>Private run <code>{rid}</code> · {h(r["created"])}</p><p>Coverage {h(r["coverage"]["state"])} · '
         f'{len(items)} review items · {len(r["findings"])} observations</p></section>']
    out.append('<nav class="report-links" aria-label="Scan result sections">'
               '<a href="#findings">Findings and fixes</a><a href="#coverage">Check coverage</a>'
               '<a href="#pipeline">CI/CD verification</a><a href="#share">Share evidence</a></nav>')
    checks = {c["id"]: c for c in r.get("checks", [])}
    out.append("<h2>What ran?</h2><ul>")
    for c in checks.values():
        targets=c.get("targets",[])
        complete=sum(t.get("state")=="complete" for t in targets)
        count=f" · {complete}/{len(targets)} targets complete" if targets else ""
        out.append(f'<li>{h(c["id"])} · {h(c["outcome"])}{count}</li>')
    discovery=sum(str(g).startswith("discovery:") or isinstance(g,dict) and g.get("check")=="discovery" for g in r["coverage"].get("gaps",[]))
    trial=checks.get("pipelines.trial",{})
    executed=[t for t in trial.get("targets",[]) if t.get("result") in ("PASS","FAIL")]
    execution=(f"{len(executed)} jobs with recorded pass/fail; {len(trial.get('targets',[]))-len(executed)} without a verified outcome."
               if trial else "not requested.")
    out.append(f'</ul><p>Discovery gaps: {discovery}. Local CI execution: {h(execution)}</p>')
    effects={o["fingerprint"]:o["effect"] for o in (r.get("policy") or {}).get("outcomes",[])}
    def blocks(entry):
        if effects:
            return any(effects.get(key)=="BLOCK" for key in [entry.get("key"),*entry.get("members",[])])
        return entry["priority"]=="high" and r["decision"]=="BLOCK"
    ranked=findings.select(items,labels)
    blockers=[pair for pair in ranked if blocks(pair[1])]
    out.append(f'<h2>What blocked release?</h2><p>{len(blockers)} blocking review items. {h(r["decision_rationale"])}</p>')
    prior=field(query,"verify")
    if prior:
        compared=next((v for v in (r.get("comparison") or {}).get("review_items",[]) if v["key"]==prior),None)
        if compared:
            out.append(f'<section><h2>Selected fix: {h(compared["status"])}</h2><p>{h(compared["title"])} · {h(compared["reason"])}</p></section>')
    actionable=[pair for pair in ranked if not effects or any(effects.get(key)!="WAIVED" for key in (pair[1].get("members") or [pair[1].get("key")]))]
    if actionable:
        top=(blockers or actionable)[0]
        out.append(f'<h2>Fix first</h2><p>{h(top[1]["title"])} · {h(findings.location(top[1]))}</p>'
                   f'<p>{h(top[1].get("remedy") or "Review the source evidence.")} <a href="?item={top[0]}#findings">Inspect finding</a></p>')
    if r["coverage"].get("gaps"):
        out.append('<p><a href="#coverage">Why is coverage incomplete?</a></p>')
    if r.get("policy"):
        out.append("<section><h2>Environment policy</h2>"+"".join("<p>"+h(line)+"</p>" for line in policy.describe(r))+"</section>")
    if "infrastructure" in r:
        out.append("<section><h2>Infrastructure changes</h2>"+"".join("<p>"+h(line)+"</p>" for line in describe_infrastructure(r))+"</section>")
    filters = '<label>Search findings <input name="search" value="'+h(field(query,"search"))+'"></label>'
    images=sorted({e["image"] for e in items if e.get("image")})
    packages=sorted({e["package"] for e in items if e.get("package") and (not image or e.get("image")==image)})
    for name, label, choices in (("package","Package",packages),("image","Image",images),("priority","Priority",PRIORITIES),("check","Check",CHECK_IDS),
                                 ("status","Triage status",triage.STATUSES),("hide","Hide folder",findings.folder_counts(items)),
                                 ("sort","Order by",("priority","check","location","rule","status"))):
        select = '<option value="">All</option>' if name!="sort" else ""
        for value in choices:
            selected = "selected" if field(query,name)==value else ""
            select += f'<option {selected}>{h(value)}</option>'
        filters += f'<label>{label} <select name="{name}">{select}</select></label>'
    out.append(f'<h2 id="findings">Findings</h2><p>{len(shown)} of {len(items)} review items</p><details><summary>Filter and sort</summary>'
               f'<form>{filters}<button>Apply filters</button></form></details>')
    if images:
        from collections import Counter
        counts=Counter(e["image"] for _,e in shown if e.get("image"))
        if counts:
            links=[]
            for ref,n in counts.most_common():
                params={**query,"image":[ref],"page":[],"item":[]}
                links.append(f'<a href="?{h(urlencode(params,doseq=True))}#findings">{h(ref)} ({n})</a>')
            out.append('<details><summary>Browse findings by image</summary>'+" · ".join(links)+'</details>')
    if label_error:
        out.append("<p>Local triage labels unavailable. "+h(label_error)+"</p>")
    # Display grouping never changes saved review identity, policy counts, triage or exports.
    buckets={}
    for pair in shown:
        number,entry=pair
        group=(entry["image"],entry["package"],entry["rule"]) if entry.get("image") and entry.get("package") else number
        buckets.setdefault(group,[]).append(pair)
    groups=list(buckets.values())
    page_size=25 if images else 10
    page_count=max(1,(len(groups)+page_size-1)//page_size)
    try:
        page_number=min(page_count,max(1,int(field(query,"page") or 1)))
    except ValueError:
        page_number=1
    selected=field(query,"item")
    selected_group=next((i for i,g in enumerate(groups) if any(str(n)==selected for n,e in g)),None)
    if selected_group is not None:
        page_number=selected_group//page_size+1
    visible=groups[(page_number-1)*page_size:page_number*page_size]
    rows=findings.export_rows([g[0] for g in visible],labels)
    if rows:
        active_group=groups[selected_group] if selected_group is not None else visible[0]
        occurrences=findings.export_rows(active_group,labels)
        focus=next((row for row in occurrences if str(row["id"])==selected),occurrences[0])
        def selection_link(number):
            return "?"+h(urlencode({**query,"item":[number],"page":[page_number]},doseq=True))+"#issue-detail"
        out.append('<div class="review-grid"><div class="issue-table"><table aria-label="Findings"><thead><tr>'
                   '<th>Priority</th><th>Issue</th><th>Location</th></tr></thead><tbody>')
        for row,bucket in zip(rows,visible):
            entry=bucket[0][1]
            title=f'{entry["package"]} · {entry["rule"]} · {len(bucket)} occurrence(s)' if entry.get("image") and entry.get("package") else row["title"]
            current=' aria-current="true"' if bucket is active_group else ''
            out.append(f'<tr><td>{h(row["priority"])}</td><td><a{current} href="{selection_link(row["id"])}">'
                       f'{h(title)}</a></td><td>{h(row["location"])}</td></tr>')
        out.append('</tbody></table></div><article class="issue-detail" id="issue-detail" aria-label="Selected finding">'
                   f'<small>#{h(focus["id"])} · {h(focus["priority"])} · {h(focus["check"])}</small>'
                   f'<h3>{h(focus["title"])}</h3><code>{h(focus["location"] if focus["location"]!="?" else "Exact location unavailable")}</code><dl>')
        if len(occurrences)>1:
            out.append('<dt>Package occurrences</dt><dd><ul>')
            for n,e in active_group:
                detail=" · ".join(str(e[k]) for k in ("installed","package_target","package_layer","service") if e.get(k))
                out.append(f'<li><a href="{selection_link(n)}">#{n} · {h(detail or "Recorded occurrence")}</a></li>')
            out.append("</ul></dd>")
        entry=items[focus["id"]-1]
        for label, value in (("Affected service",entry.get("service")),("Package target",entry.get("package_target")),("Package layer",entry.get("package_layer")),("Recorded owner",entry.get("owner") or "Unassigned"),("Affected component", focus["component"]), ("Why this priority", focus["rationale"]),
                             ("Confidence", focus["confidence"]), ("Evidence", focus["evidence"]),
                             ("Missing evidence", " · ".join(focus["missing_evidence"])), ("Suggested fix", focus["remedy"] or "No verified correction is available. Inspect the recorded evidence and rerun the affected check.")):
            if value:
                out.append(f'<dt>{label}</dt><dd>{h(value)}</dd>')
        out.append(f'</dl><details><summary>Contributing observations ({focus["sources"]})</summary>{pretty(focus["observations"])}</details>')
        if focus["key"]:
            if r["project"].get("input",{}).get("device_upload"):
                destination="/infrastructure" if "infrastructure" in r else "/scans"
                out.append(f'<a href="{destination}?baseline={rid}&amp;verify={h(focus["key"])}">Verify this fix with an updated upload</a>')
            elif r["project"].get("root"):
                out.append(form(csrf,hidden("scan_request",secrets.token_hex(16))+hidden("verb","rerun")+hidden("verify",focus["key"]),"Verify this fix with a rerun"))
        if focus["key"] and project_id:
            out.append('<details><summary>Local triage · '+h(focus["triage"])+'</summary>'+form(csrf,hidden("verb","triage")+hidden("key",focus["key"])+hidden("view",urlencode({**query,"page":[page_number]},doseq=True))+
                       '<label>Status <select name="status">'+options([focus["triage"]]+[s for s in triage.STATUSES if s!=focus["triage"]])+'</select></label>'+
                       f'<label>Private note <input name="note" value="{h(focus["triage_note"])}"></label>',"Save triage")+'</details>')
        cfg = env["prism.session"].get("blackbox", {})
        if focus["key"]:
            selected_provider = cfg.get("provider") or "openai"
            provider_choices = [selected_provider] + [p for p in providers.PROVIDERS if p != selected_provider]
            out.append('<details><summary>Get model guidance for this finding</summary>'+form(csrf,
                       hidden("verb","advice-preview")+hidden("finding",focus["key"])+
                       '<label>Provider <select name="provider">'+options(provider_choices)+'</select></label>'+
                       f'<label>Model ID <input name="model" required value="{h(cfg.get("model",""))}"></label>',
                       "Preview finding advice")+'</details>')
        from prism.team.handoff import ACTIONS
        project=env.get("prism.project")
        if focus["key"] and focus["check"] in ACTIONS:
            for enabled,verb,label in ((cfg.get("mode")=="team","remote-preview","hosted team"),
                                      (project and project["role"] in ("owner","uploader"),"share-preview","active project")):
                if enabled:
                    out.append(form(csrf,hidden("verb",verb)+hidden("finding",focus["key"])+
                        '<label>Assignee (project member, optional)<input name="owner"></label>',
                        "Preview finding handoff to "+label))
        out.append('</article></div>')
    if page_count > 1:
        controls = [f'Page {page_number} of {page_count}']
        for target, label in ((page_number - 1, "Previous"), (page_number + 1, "Next")):
            if 1 <= target <= page_count:
                params = urlencode({**query, "item": [], "page": [target]}, doseq=True)
                controls.append(f'<a href="?{h(params)}#findings">{label}</a>')
        out.append("<p>" + " · ".join(controls) + "</p>")
    if selected and selected_group is None:
        out.append("<p>The selected occurrence is outside the current filters.</p>")
    if not rows: out.append("<p>No matching review items.</p>")
    suffix = "?"+h(urlencode(query,doseq=True)) if query else ""
    out.append(f'<p>Private findings export (includes triage notes) · <a href="{path}/findings.json{suffix}">JSON</a> · <a href="{path}/findings.csv{suffix}">CSV</a></p>')
    out.append('<section id="coverage"><h2>Coverage · '+h(r["coverage"]["state"])+'</h2>')
    checks = {check["id"]: check for check in r.get("checks", [])}
    gaps = {}
    for gap in r["coverage"].get("gaps", []):
        if isinstance(gap, dict):
            group = gap.get("check") or "Other coverage"
            reason = " · ".join(str(gap[k]) for k in ("file", "path", "reason", "detail") if gap.get(k)) or json.dumps(gap)
        else:
            prefix, separator, reason = str(gap).partition(": ")
            if separator and (prefix in checks or prefix == "discovery"):
                group = prefix
            else:
                group, reason = "Other coverage", str(gap)
        gaps.setdefault(group, []).append(reason)
    out.append('<table aria-label="Scan coverage"><thead><tr><th>Check</th><th>Result</th>'
               '<th>Observations</th><th>Coverage gaps</th></tr></thead><tbody>')
    for name in dict.fromkeys([*checks, *gaps]):
        check = checks.get(name, {})
        reasons = gaps.get(name, [])
        detail = "—"
        if reasons:
            label = "gap" if len(reasons) == 1 else "gaps"
            detail = (f'{h(coverage_summary(reasons))}<details><summary>{len(reasons)} {label}</summary><ul>' +
                      "".join(f'<li>{h(reason)}</li>' for reason in reasons) + '</ul></details>')
        out.append(f'<tr><th scope="row">{h(name)}</th><td>{h(check.get("outcome", "incomplete"))}</td>'
                   f'<td>{h(check.get("finding_count", "—"))}</td><td>{detail}</td></tr>')
    out.append('</tbody></table>')
    out.append('<details><summary>Discovery and source evidence</summary>'+pretty(r.get("inventory"))+
               pretty(r.get("checks",[]))+pretty(r["project"])+'</details></section>')
    if comparison := r.get("comparison"):
        out.append("<section><h2>Fix verification</h2>")
        for state,count in comparison.get("review_summary",comparison.get("summary",{})).items():
            out.append(f'<p>{h(state.capitalize())} · {h(count)}</p>')
        out.append('<details><summary>Comparison evidence</summary>'+pretty(comparison)+'</details></section>')
    if r["project"].get("input", {}).get("device_upload"):
        out.append(f'<p><a href="/{"infrastructure" if "infrastructure" in r else "scans"}?baseline={rid}">Select an updated copy from your device</a> · baseline {rid}</p>')
    elif r["project"].get("root"): out.append(form(csrf,hidden("scan_request",secrets.token_hex(16))+hidden("verb","rerun"),"Rerun local jobs and verify against this scan" if "pipelines.trial" in checks else "Rerun and verify against this scan"))
    trial = checks.get("pipelines.trial")
    out.append('<section id="pipeline"><h2>CI/CD verification</h2>')
    if trial:
        out.append('<p>Local Docker trial · '+h(trial["outcome"])+'</p>')
        for t in trial.get("targets", []):
            out.append(f'<p><strong>{h(t.get("result","UNVERIFIED"))}</strong> · {h(t["id"])}')
            if "exit_code" in t:
                out.append(f' · step {h(t["step"])} · exit {h(t["exit_code"])}')
            out.append(' · '+h(t["reason"])+'</p>' if t.get("reason") else '</p>')
            if t.get("transcript"):
                out.append("<details><summary>Runner output</summary><pre>"+h("\n".join(t["transcript"]))+"</pre><p>Only PASS, FAIL and SKIP output lines are retained.</p></details>")
    out.append(f'<a href="/scans?stage=ci&amp;from={rid}">Check CI/CD and run a local trial</a></section>')
    project=env.get("prism.project")
    cfg = env["prism.session"].get("blackbox", {})
    if cfg.get("mode") == "team":
        out.append(f'<section><h2>Share summary with hosted team</h2><p>{h(cfg["origin"])} · {h(cfg["workspace"])}/{h(cfg["project"])}</p>'
                   '<p>Share the decision, coverage and check totals. The summary omits finding locations and fixes. Use the selected finding’s handoff to approve those fields separately.</p>'
                   f'<details><summary>Connect this repository to the team</summary><p>On the hosted team service, replace ACTOR with the uploader identity.</p>'
                   f'<pre>prism-team map {h(cfg["workspace"])} {h(cfg["project"])} ACTOR {h(project_id or "run-"+rid)}</pre></details>'
                   +form(csrf, hidden("verb","remote-preview"), "Preview cloud upload")+'</section>')
    out.append('<section id="share"><h2>Share with a project</h2>')
    if project and project["role"] in ("uploader","owner"):
        mapping = project_id or "run-"+rid
        out.append(f'<p>Map this local project before the first upload.</p><pre>prism-team map {h(project["w"])} {h(project["p"])} '
                   f'{h(env["prism.actor"])} {h(mapping)}</pre>'+form(csrf,hidden("verb","share-preview"),"Preview shared report"))
    else: out.append('<a href="/signin">Sign in with an uploader or owner grant</a>')
    out.append('</section><details><summary>Advice</summary>'+form(csrf,hidden("verb","advice-preview")+
               '<label>Provider <select name="provider">'+options(providers.PROVIDERS)+'</select></label>'
               '<label>Model ID <input name="model" required></label>',"Preview advice request")+'</details>')
    return html("Scan result","".join(out))
