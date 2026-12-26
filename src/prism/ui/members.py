"""Project membership and pre-share audience inspection."""
from urllib.parse import parse_qs
from prism.team.store import Denied, transaction
from prism.team.web import h
from .workspace import field, form, html, read_form


def route(site, env, token):
    active = env.get("prism.project")
    if not active or not token:
        raise Denied("Sign in and select the destination project to inspect its audience.")
    query = parse_qs(env.get("QUERY_STRING", ""))
    w, p = (field(query, "workspace") or active["w"], field(query, "project") or active["p"])
    csrf = env["prism.session"]["csrf"]
    with transaction(site.team.path) as db:
        actor = site.team.access(db, token, w, p)
        role = db.execute("SELECT role FROM members WHERE w=? AND p=? AND actor=?", (w,p,actor)).fetchone()[0]
        if env["REQUEST_METHOD"] == "POST":
            site.team.access(db, token, w, p, ("owner",))
            data = read_form(env, csrf)
            target, new = field(data,"actor"), field(data,"role")
            if field(data,"scope") != f"{w}/{p}" or new not in ("reviewer","uploader","owner","revoked"):
                raise ValueError("Check the project and role.")
            if target == actor:
                raise ValueError("Another owner must change your access.")
            if not db.execute("SELECT 1 FROM people WHERE actor=?", (target,)).fetchone():
                raise ValueError("Ask the host operator to create a personal token for this account first.")
            db.execute("""INSERT INTO members VALUES(?,?,?,?) ON CONFLICT(w,p,actor)
                          DO UPDATE SET role=excluded.role""", (w,p,target,new))
        rows = db.execute("SELECT actor,role FROM members WHERE w=? AND p=? AND role!='revoked' ORDER BY actor", (w,p))
        content = f"<p>People who can open shared evidence in {h(w)}/{h(p)}</p><ul>" + "".join(
            f"<li>{h(row['actor'])} · {h(row['role'])}</li>" for row in rows) + "</ul>"
    if role == "owner":
        content += form(csrf, f'<input type="hidden" name="scope" value="{h(w)}/{h(p)}">'
                        '<label>Account <input required name="actor"></label><label>Access <select name="role">'
                        '<option>reviewer</option><option>uploader</option><option>owner</option>'
                        '<option value="revoked">Revoke access</option></select></label>', "Save project access")
    return html("Project access", content)
