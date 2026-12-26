"""Real browser navigation and compatibility helpers for the installed workspace."""
import os
from pathlib import Path
from urllib.parse import urlsplit


def command(original,origin):
    if not os.environ.get("PRISM_TEST_WORKSPACE"):
        return original
    binary=Path(original[0]).with_name("prism")
    return [binary,"ui","--no-browser","--port",str(urlsplit(origin).port),"--db",original[original.index("--db")+1]]


def session(browser,origin,actor,token,unified=False,**kwargs):
    if not unified and not os.environ.get("PRISM_TEST_WORKSPACE"):
        return browser.new_context(http_credentials=dict(username=actor,password=token),**kwargs)
    if width := os.environ.get("PRISM_TEST_VIEWPORT"):
        kwargs["viewport"]={"width":int(width),"height":850}
    context=browser.new_context(**kwargs)
    page=context.new_page()
    page.goto(origin+"/signin")
    page.get_by_label("Personal team token").fill(token)
    page.get_by_role("button",name="Sign in",exact=True).click()
    page.get_by_role("heading",name="Overview",exact=True).wait_for()
    assert actor in page.locator("header").inner_text()
    page.close()
    return context


def private_link(log):
    return next(s.split(": ",1)[1] for s in log.read_text().splitlines() if s.startswith("Private operator link: "))


def scrub(log):
    if log.exists():
        lines=log.read_text().splitlines()
        log.write_text("\n".join(s for s in lines if not s.startswith("Private operator link: "))+"\n")


def fixture_site(team,url,operations=None):
    """Run the same phase assertions through either supported HTTP entry point."""
    if not os.environ.get("PRISM_TEST_WORKSPACE"):
        from prism.team.web import Site
        return Site(team,url,operations)
    from prism.ui.workspace import Workspace
    site=Workspace(team,url)
    if operations is not None:
        site.operations=operations
    return site
