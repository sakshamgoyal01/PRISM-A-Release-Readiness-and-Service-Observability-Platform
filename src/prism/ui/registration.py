"""Workspace forms for the existing project-scoped registration services."""
import json
from prism.team.recovery.views import redirect
from prism.team.store import Denied, transaction
from prism.team.web import h
from .workspace import field, form, html, read_form


def register(site,env,token,kind):
    project=env.get("prism.project")
    if not token or not project:
        raise Denied("Sign in as a project owner.")
    w,p=project["w"],project["p"]
    with transaction(site.team.path) as db:
        actor=site.team.access(db,token,w,p,("owner",))
    csrf=env["prism.session"]["csrf"]
    title={"recovery":"Register a recovery plan","services":"Register a service","pilots":"Register a pilot workload"}[kind]
    if env["REQUEST_METHOD"]=="POST":
        data=read_form(env,csrf)
        if field(data,"scope")!=f"{w}/{p}":
            raise Denied("Project changed. Reopen the form.")
        def document(name):
            obj=json.loads(field(data,name))
            if not isinstance(obj,dict):
                raise ValueError("Enter a JSON object.")
            return obj
        if kind=="services":
            config=document("service")
            if any(config.get(k,v)!=v for k,v in (("workspace",w),("project",p))):
                raise ValueError("Service configuration belongs to another project.")
            dep=site.sentinel.register(token,dict(config,workspace=w,project=p))
            return redirect("/s/"+dep+"/saved")
        if kind=="recovery":
            plan=site.recovery.register(token,w,p,document("plan"),document("dataset"))
            return redirect("/recovery/plans/"+plan)
        target=site.pilot.register(token,w,p,field(data,"workload"),field(data,"service_owner"),actor,
             field(data,"reviewer"),field(data,"report"),field(data,"change"),field(data,"recovery"),int(field(data,"revision")))
        return redirect("/pilots/"+target)
    inputs=f'<input type="hidden" name="scope" value="{h(w)}/{h(p)}">'
    if kind=="pilots":
        hint="Select a production change and a reviewed recovery revision for the same workload."
        for name,label in (("workload","Workload"),("service_owner","Service owner"),("reviewer","Independent reviewer"),
                           ("report","Shared infrastructure report ID"),("change","Production change key"),
                           ("recovery","Recovery report ID"),("revision","Reviewed revision")):
            inputs+=f'<label>{label}<input required name="{name}"></label>'
    else:
        hint=("Use the registered deployment format with the artifact digest, commit and authorized read-only sources."
              if kind=="services" else "Use the versioned orders recovery plan and synthetic orders-v1 backup dataset. The named approver reviews it before the first drill.")
        fields=(("service","Service configuration JSON"),) if kind=="services" else (("plan","Workload plan JSON"),("dataset","Orders dataset JSON"))
        for name,label in fields:
            inputs+=f'<label>{label}<textarea required rows="8" name="{name}"></textarea></label>'
    return html(title,f'<p>{h(w)}/{h(p)} · {h(actor)}</p><p>{hint}</p>'+form(csrf,inputs,title))
