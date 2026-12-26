"""Private BLACKBOX onboarding and explicit remote team handoff."""
import re
import secrets
from urllib.error import URLError
from urllib.parse import urlencode

from prism.advice import providers
from prism.team import client, payload
from prism.team.store import Denied
from prism.team.web import h
from .workspace import field, form, html, read_form
from prism.team.recovery.views import redirect


def guide():
    return ('<section><h2>BLACKBOX pre-deployment review</h2><ol>'
            '<li>Choose private local review or a team destination. Model advice is optional.</li>'
            '<li>Select a folder or ZIP. Review the decision, coverage and fixes for each finding.</li>'
            '<li>Check your CI/CD definitions and try supported workflow jobs locally. Correct failures and rerun.</li>'
            '</ol><p>After deployment, open Services for SENTINEL monitoring.</p></section>')


def setup(env):
    session = env["prism.session"]
    if not session.get("local"):
        raise Denied("Open the operator link from prism ui to configure private scanning.")
    if env["REQUEST_METHOD"] == "POST":
        data = read_form(env, session["csrf"])
        mode = field(data, "mode")
        provider = field(data, "provider")
        if mode not in ("local", "team") or provider and provider not in providers.PROVIDERS:
            raise ValueError("Select a valid storage mode and provider.")
        new = {"mode": mode, "provider": provider, "model": field(data, "model").strip() if provider else ""}
        if provider:
            if not new["model"]:
                raise ValueError("Enter the model ID or choose no model.")
            new["key"] = field(data, "key").strip()
        if mode == "team":
            new["origin"] = payload.origin(field(data, "origin").strip())
            for name in ("workspace", "project", "repository"):
                value = field(data, name).strip()
                (payload.repository if name == "repository" else payload.identifier)(value)
                new[name] = value
        session["blackbox"] = new
        session.pop("preview", None)
        return redirect("/scans")
    return html("Set up BLACKBOX", settings_form(session))


def settings_form(session):
    current = session.get("blackbox", {})
    def inp(name, label):
        return f'<label>{label}<input name="{name}" value="{h(current.get(name, ""))}"></label>'
    selected = current.get("mode") == "team"
    fields = ('<fieldset><legend>Where should the review live?</legend>'
              '<label><input type="radio" name="mode" value="local" '+('' if selected else 'checked')+'> Private on this computer</label>'
              '<label><input type="radio" name="mode" value="team" '+('checked' if selected else '')+'> Share with a hosted PRISM team</label>'
              '<p>Scanning happens locally. Team mode sends a redacted review after you approve its contents and destination.</p>'
              '<div id="team-destination">'+inp("origin","Team service URL")+inp("workspace","Workspace")+inp("project","Project")+
              inp("repository","Repository (owner/name)")+
              '<p>Your team operator supplies the URL, project mapping and uploader token. Enter the token when approving the upload.</p></div></fieldset>'
              '<fieldset><legend>Model advice (optional)</legend><label>Provider <select name="provider"><option value="">No model</option>'+
              ''.join(f'<option value="{p}" '+('selected' if current.get("provider")==p else '')+f'>{v.label}</option>'
                      for p,v in providers.PROVIDERS.items())+'</select></label><div id="model-settings">'+inp("model","Model ID")+
              '<label>API key <input type="password" autocomplete="off" name="key"></label>'
              '<p>Signing in or out clears the entered API key. Re-enter it here to use it again. Leave it blank to use the provider environment variable. '
              'Advice sends only approved rule, priority and severity metadata. Paths, source and notes stay private. Scanner fixes are available without a model.</p></div></fieldset>')
    return form(session["csrf"], fields, "Continue to scan", "/blackbox/setup")


def remote_review(env, rid, data):
    session = env["prism.session"]
    cfg = session.get("blackbox", {})
    if cfg.get("mode") != "team":
        raise Denied("Select a hosted team destination in BLACKBOX setup.")
    origin = cfg["origin"]
    raw = payload.preview(rid, cfg["workspace"], cfg["project"], cfg["repository"],
                          finding=field(data,"finding") or None, owner=field(data,"owner"))
    approval = payload.approval(origin, raw)
    binding = (rid, "remote", approval)
    if field(data, "verb") == "remote-preview":
        nonce = secrets.token_urlsafe(24)
        session["preview"] = (nonce, binding)
        controls = (f'<input type="hidden" name="nonce" value="{nonce}"><input type="hidden" name="verb" value="remote-upload">'
                    '<label>Team uploader token <input name="remote-token" required type="password" autocomplete="off"></label>')
        for name in ("finding","owner"):
            controls+=f'<input type="hidden" name="{name}" value="{h(field(data,name))}">'
        audience = origin + "/members?" + urlencode({"workspace":cfg["workspace"],"project":cfg["project"]})
        return html("Review finding handoff" if field(data,"finding") else "Review cloud upload", f'<p>Destination {h(origin)} · {h(cfg["workspace"])}/{h(cfg["project"])}</p>'
                    f'<a href="{h(audience)}" target="_blank" rel="noreferrer">Inspect who can open this report</a><pre>{h(raw.decode())}</pre>'+form(session["csrf"], controls, "Approve cloud upload")+
                    form(session["csrf"], '<input type="hidden" name="verb" value="cancel">', "Cancel"))
    if session.pop("preview", None) != (field(data, "nonce"), binding):
        raise ValueError("Reopen the preview to approve the current report and destination.")
    try:
        shared = client.upload(origin, field(data, "remote-token"), raw, approval)
    except (URLError, OSError):
        raise ValueError("The team service could not be reached. Check the URL, then preview again.") from None
    if not isinstance(shared, str) or not re.fullmatch("[a-f0-9]{32}", shared):
        raise ValueError("The service returned an invalid review ID. Check the team project before retrying.")
    return html("Shared release review", f'<p>Shared with {h(cfg["workspace"])}/{h(cfg["project"])}.</p>'
                f'<a href="{h(origin)}/r/{shared}">Open the team review</a>')
