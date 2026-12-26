"""Single-host HTTPS team workspace and shared collector."""
import argparse
import asyncio
import ipaddress
import os
from pathlib import Path
import sys
import socket
from urllib.parse import urlsplit

import uvicorn
from uvicorn.middleware.wsgi import WSGIMiddleware

from prism.team.payload import origin
from prism.team.store import Team
from prism.ui.workspace import Workspace


def team_app(site):
    # Uvicorn's WSGI bridge buffers request bodies. Only bounded, length-delimited
    # team requests belong on this origin. Folder and ZIP intake stays on loopback.
    bridge = WSGIMiddleware(site)

    async def app(scope, receive, send):
        headers = dict(scope["headers"])
        length = headers.get(b"content-length", b"0")
        if (b"transfer-encoding" in headers or not length.isdigit() or len(length)>10 or
                int(length)>1024*1024 or (scope["method"]=="POST" and not int(length))):
            await send({"type":"http.response.start","status":413,"headers":[]})
            await send({"type":"http.response.body","body":b"Use a length-delimited team request up to 1 MiB."})
            return
        await bridge(scope,receive,send)
    return app


async def run(args):
    public = origin(args.origin)
    if urlsplit(public).scheme != "https":
        raise ValueError("Supply the HTTPS address on the certificate, including the listener port.")
    address = ipaddress.ip_address(args.bind)
    if not (address.is_private and not address.is_unspecified and not address.is_multicast and not address.is_reserved):
        raise ValueError("Bind to one private interface or loopback address.")
    site = Workspace(Team(args.db), public)
    site.team_only = True
    config = uvicorn.Config(team_app(site), interface="asgi3", ws="none", host=str(address), port=urlsplit(public).port or 443,
                            ssl_certfile=args.cert, ssl_keyfile=args.key, proxy_headers=False,
                            access_log=False, lifespan="off", limit_concurrency=64)
    server = uvicorn.Server(config)
    listener = socket.socket(socket.AF_INET6 if address.version==6 else socket.AF_INET,socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind((str(address),config.port))
        listener.setblocking(False)
    except OSError:
        listener.close()
        raise
    task = asyncio.create_task(server.serve(sockets=[listener]))
    while not task.done() and not server.started:
        await asyncio.sleep(.05)
    if not server.started:
        await task
        return 1
    worker = None
    try:
        print(f"Team sign-in {public}/signin · readiness {public}/readyz", flush=True)
        while not task.done():
            worker = await asyncio.create_subprocess_exec(sys.executable, "-m", "prism.team.host", "--worker", args.db,
                                                         env=dict(os.environ,PRISM_SUPERVISOR_PID=str(os.getpid())))
            while not task.done() and worker.returncode is None:
                await asyncio.sleep(.2)
            if not task.done():
                print("Collector exited. Retrying in five seconds. Inspect worker diagnostics and /readyz.",
                      file=sys.stderr,flush=True)
                await asyncio.sleep(5)
        return 0
    finally:
        server.should_exit = True
        if worker and worker.returncode is None:
            worker.terminate()
            try:
                await asyncio.wait_for(worker.wait(), 5)
            except asyncio.TimeoutError:
                worker.kill()
                await worker.wait()
        await task
        listener.close()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bind", required=True, help="Private interface IP")
    p.add_argument("--origin", required=True, help="Teammate-facing HTTPS origin")
    p.add_argument("--cert", required=True, help="Certificate chain PEM")
    p.add_argument("--key", required=True, help="Private key PEM")
    p.add_argument("--db", default=os.getenv("PRISM_TEAM_DB", str(Path.home()/".prism-team/team.db")))
    try:
        return asyncio.run(run(p.parse_args(argv)))
    except KeyboardInterrupt:
        return 130
    except (ValueError, OSError) as err:
        p.exit(1, f"Cannot start team host: {err}\n")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--worker":
        from .worker import main as worker_main
        worker_main(["--db", sys.argv[2]])
    else:
        raise SystemExit(main())
