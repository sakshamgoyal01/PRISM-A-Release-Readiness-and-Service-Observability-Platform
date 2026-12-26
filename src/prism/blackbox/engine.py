"""The single BLACKBOX scan entry point used by the CLI and Streamlit."""
import hashlib
import os
import stat

from prism import __version__
from prism.blackbox import gha, rules

WORKFLOW_DIR = (".github", "workflows")
SUFFIXES = (".yml", ".yaml")
MAX_FILE_BYTES = 1_048_576
MAX_FILES = 256
SCOPE = dict(checks=[f"{rules.CHECK}@{rules.CHECK_VERSION}"],
             include=[".github/workflows/*.yml", ".github/workflows/*.yaml"])


def scanner_info():
    return dict(name="prism-blackbox", version=__version__, checks={rules.CHECK: rules.CHECK_VERSION},
                rules={rule: meta["version"] for rule, meta in rules.RULES.items()})


def _read_regular_file(path):
    """Read without following symlinks, bounded in size."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
        data = b""
        while len(data) <= MAX_FILE_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"larger than {MAX_FILE_BYTES} bytes")
    return data


def _file_entry(relative, workflow):
    return dict(path=relative, state=workflow.state, reason=workflow.reason, line=workflow.line,
                gaps=list(workflow.gaps), file_gaps=list(workflow.file_gaps),
                jobs=[dict(job=j.job, line=j.line, state=j.state, reason=j.reason) for j in workflow.jobs])


def _resolution(relative, job):
    declaration = job.declaration
    return dict(file=relative, job=job.job, job_line=job.line, state=job.state, source=job.source, calls=job.calls,
                reason=job.reason, unknowns=list(job.unknowns),
                declaration=None if declaration is None else dict(
                    kind=declaration.kind, line=declaration.line, text=declaration.text, scopes=declaration.scopes))


def scan(folder):
    """Run only the native GitHub Actions permission check through the repository-wide coordinator."""
    from prism.scan import coordinator
    return coordinator.scan(folder, checks=[rules.CHECK])


def scan_workflows(root):
    """Check .github/workflows under root. Returns files, resolutions, findings, gaps and content digests."""
    files, resolutions, findings, gaps, digests = [], [], [], [], []
    directory = root.joinpath(*WORKFLOW_DIR)
    linked = [p for p in (root / WORKFLOW_DIR[0], directory) if p.is_symlink()]
    if linked:
        gaps.append(f"{linked[0].relative_to(root).as_posix()} is a symbolic link and was not followed")
    elif directory.is_dir():
        try:
            names = sorted(e.name for e in os.scandir(directory) if e.name.endswith(SUFFIXES))
        except OSError as error:
            names = []
            gaps.append(f".github/workflows could not be listed: {error.strerror}")
        if len(names) > MAX_FILES:
            gaps.append(f"{len(names)} workflow files found; only the first {MAX_FILES} were checked")
            names = names[:MAX_FILES]
        for name in names:
            relative = "/".join((*WORKFLOW_DIR, name))
            path = directory / name
            if path.is_symlink():
                files.append(dict(path=relative, state="skipped", reason="symbolic link not followed", jobs=[]))
                continue
            try:
                data = _read_regular_file(path)
                text = data.decode("utf-8-sig")
            except OSError as error:
                files.append(dict(path=relative, state="failed", reason=f"could not be read: {error.strerror}",
                                  jobs=[]))
                continue
            except UnicodeDecodeError:
                files.append(dict(path=relative, state="failed", reason="not valid UTF-8", jobs=[]))
                continue
            except ValueError as error:
                files.append(dict(path=relative, state="failed", reason=str(error), jobs=[]))
                continue
            digests.append(f"{relative}\0{hashlib.sha256(data).hexdigest()}")
            workflow = gha.parse_workflow(text)
            files.append(_file_entry(relative, workflow))
            resolutions.extend(_resolution(relative, job) for job in workflow.jobs)
            findings.extend(rules.evaluate(relative, workflow))
    findings.sort(key=lambda f: (f["priority"] != "high", f["file"], f["line"], f["rule"]))
    return files, resolutions, findings, gaps, digests
