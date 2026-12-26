"""Normal team forms through the installed production ASGI-to-WSGI bridge, without sockets."""
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlencode

from phase6 import provision
from prism.team.host import team_app
from prism.ui.workspace import Workspace


async def run(work):
    db,tokens,config,_,_=provision(work)
    private=Path(os.environ["PRISM_HOME"])
    private.rename(private.with_name("scanner-offline"))
    origin="https://prism.internal:8443"
    workspace=Workspace(db,origin)
    workspace.team_only=True
    app=team_app(workspace)

    async def request(session,path,fields=None):
        raw=urlencode(fields or {}).encode()
        headers=[(b"host",b"prism.internal:8443"),(b"cookie",session.get("cookie","").encode())]
        if fields is not None:
            headers.extend([(b"content-type",b"application/x-www-form-urlencoded"),(b"origin",origin.encode()),
                            (b"content-length",str(len(raw)).encode())])
        path,_,query=path.partition("?")
        scope=dict(type="http",method="POST" if fields is not None else "GET",http_version="1.1",
                   scheme="https",path=path,root_path="",query_string=query.encode(),headers=headers)
        messages=[]
        async def receive():
            return {"type":"http.request","body":raw,"more_body":False}
        async def send(message):
            messages.append(message)
        await app(scope,receive,send)
        first,*rest=messages
        assert first["type"]=="http.response.start"
        cookie={k.lower():v for k,v in first["headers"]}[b"set-cookie"].decode()
        assert "HttpOnly" in cookie and "Secure" in cookie
        session["cookie"]=cookie.split(";")[0]
        return first["status"],b"".join(msg["body"] for msg in rest).decode()

    async def submit(session,path,fields):
        status,body=await request(session,path)
        assert status==200
        csrf=re.search('name="csrf" value="([^"]+)"',body)[1]
        return await request(session,path,dict(fields,csrf=csrf))

    owner,reviewer={},{}
    for session,actor in ((owner,"alice"),(reviewer,"ben")):
        assert (await submit(session,"/signin",{"token":tokens[actor]}))[0]==303
        assert actor in (await request(session,"/"))[1]
    export="/r/"+config["report"]+"/export"
    status,record=await request(reviewer,export)
    assert status==200 and json.loads(record)["revision"]==config["commit"]
    assert (await request(owner,"/_open?key="+workspace.launch_key))[0] in (401,403)
    assert (await submit(owner,"/members",dict(scope="release/widget",actor="ben",role="revoked")))[0]==200
    assert (await request(reviewer,export))[0]==403
    assert (await submit(owner,"/signin",{"verb":"logout"}))[0]==303
    assert (await submit(owner,"/signin",{"token":tokens["eve"]}))[0]==303
    assert (await request(owner,export))[0]==403
    print("PASS installed ASGI gateway · secure session cookies · authorized shared JSON with scanner offline · immediate revocation · switch to foreign account denied")


if __name__=="__main__":
    asyncio.run(run(Path(sys.argv[1]).resolve()))
