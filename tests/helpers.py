import contextlib
import os
import shutil
import tempfile
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "fixtures" / "repositories"
EXPECTED = REPO / "fixtures" / "reports" / "expected.json"


@contextlib.contextmanager
def isolated_home(checks="gha.permissions"):
    """A private PRISM_HOME with no provider keys in the environment.

    By default only the native GitHub Actions permission check runs, so tests
    written for it do not depend on which external scanners are installed.
    Pass checks="" to run every check.
    """
    with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"PRISM_HOME": str(Path(tmp) / "home"), "OPENAI_API_KEY": "", "ANTHROPIC_API_KEY": "",
                         "PRISM_PROVIDER_ENDPOINT": "", "PRISM_CHECKS": checks}):
        yield Path(tmp)


FAKE_TOOL = REPO / "tests" / "fakes" / "fake_tool.py"
FAKE_NAMES = ("semgrep", "gitleaks", "trivy", "taudit")


@contextlib.contextmanager
def fake_tools(*names, control=None):
    """Put deterministic fake scanners (all four by default) first on PRISM's tool path, hiding real ones."""
    import json
    import sys
    with tempfile.TemporaryDirectory(prefix="prism-fakes-") as tmp:
        bin_dir = Path(tmp) / "bin"
        bin_dir.mkdir()
        control_path = Path(tmp) / "control.json"
        control_path.write_text(json.dumps(control or {}))
        for name in names or FAKE_NAMES:
            script = bin_dir / name
            script.write_text(f"#!/bin/sh\nPRISM_FAKE_CONTROL='{control_path}' exec '{sys.executable}' "
                              f"'{FAKE_TOOL}' {name} \"$@\"\n")
            script.chmod(0o755)
        with mock.patch.dict(os.environ, {"PRISM_TOOLS_PATH": str(bin_dir), "PATH": "/usr/bin:/bin",
                                          "PRISM_TRIVY_CACHE": str(Path(tmp) / "trivy-cache")}):
            yield control_path


def copy_fixture(name, destination):
    target = Path(destination) / name
    shutil.copytree(FIXTURES / name, target)
    return target


def workflow(root, text, name="ci.yml"):
    directory = Path(root) / ".github" / "workflows"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(text)
    return directory / name
