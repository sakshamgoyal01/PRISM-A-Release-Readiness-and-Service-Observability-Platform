import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from prism.scan import tools


def fake_docker(directory, output, exit_code=0):
    path = Path(directory) / "docker"
    path.write_text(f"#!/bin/sh\n[ \"$1 $2\" = 'context inspect' ] || exit 9\necho '{output}'\nexit {exit_code}\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


class EngineEnv(unittest.TestCase):
    def test_local_context_socket_is_passed_to_trivy(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DOCKER_HOST", None)
            docker = fake_docker(tmp, "unix:///Users/me/.docker/run/docker.sock")
            self.assertEqual(tools.engine_env("docker", docker),
                             {"DOCKER_HOST": "unix:///Users/me/.docker/run/docker.sock"})

    def test_remote_contexts_failures_and_explicit_settings_are_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DOCKER_HOST", None)
            self.assertEqual(tools.engine_env("docker", fake_docker(tmp, "tcp://build-host:2376")), {})
            self.assertEqual(tools.engine_env("docker", fake_docker(tmp, "ssh://me@host")), {})
            self.assertEqual(tools.engine_env("docker", fake_docker(tmp, "unix:///x.sock", exit_code=1)), {})
            self.assertEqual(tools.engine_env("docker", str(Path(tmp) / "missing")), {})
            self.assertEqual(tools.engine_env("podman", fake_docker(tmp, "unix:///x.sock")), {})
            os.environ["DOCKER_HOST"] = "unix:///custom.sock"
            self.assertEqual(tools.engine_env("docker", fake_docker(tmp, "unix:///other.sock")), {})


if __name__ == "__main__":
    unittest.main()
