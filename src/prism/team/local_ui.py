"""Sharing controls for the local scanner only."""
import os

from . import payload
from .client import upload


def render(st, run_id):
    with st.expander("Share with team"):
        url = st.text_input("Team site origin", value=os.getenv("PRISM_TEAM_URL","http://127.0.0.1:8610"))
        w,p = st.columns(2)
        workspace = w.text_input("Destination workspace")
        project = p.text_input("Team project")
        repo = st.text_input("Mapped repository (owner/repository)")
        token = st.text_input("Team access token", type="password")
        key = "team-share-preview"
        if st.button("Preview team report",disabled=not all((url,workspace,project,repo))):
            try:
                raw = payload.preview(run_id,workspace,project,repo)
                st.session_state[key] = (payload.origin(url),raw,payload.approval(url,raw))
            except (OSError,ValueError) as error:
                st.error(str(error))
        if key in st.session_state:
            dest,raw,approved = st.session_state[key]
            try:
                current = payload.preview(run_id,workspace,project,repo)
                valid = dest == payload.origin(url) and raw == current
            except (OSError,ValueError):
                valid = False
            if not valid:
                del st.session_state[key]
                st.info("Destination or report changed. Preview again.")
                return
            st.text(f"Upload to {dest} · {workspace}/{project}")
            st.code(raw.decode(), language="json")
            approve,cancel = st.columns(2)
            if cancel.button("Cancel sharing"):
                del st.session_state[key]
                st.rerun()
            if approve.button("Approve and upload",disabled=not token):
                try:
                    rid = upload(url,token,current,approved)
                    del st.session_state[key]
                    st.success("Team report uploaded.")
                    st.link_button("Open shared report",dest + "/r/" + rid)
                except (OSError,ValueError) as error:
                    st.error(str(error))
