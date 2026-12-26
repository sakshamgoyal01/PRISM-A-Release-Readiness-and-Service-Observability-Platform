"""Assemble the monorepo fixture's built images as `docker save` archives, without a container engine.

Each archive holds the real alpine:3.12.0 linux/amd64 base layer (downloaded
once from Docker Hub and verified against its manifest digest) and an
application layer with the service's files and pinned packages, as a build of
the fixture Dockerfile would produce. Usage:

    python fixtures/tools/build_image_archives.py REPO_DIR [--cache DIR] [--only api,web-dev,web-prod]
"""
import argparse
import gzip
import hashlib
import io
import json
import tarfile
import urllib.request
from pathlib import Path

BASE_INDEX = "sha256:185518070891758909c9f839cf4ca393ee977ac378609f700f60a771a2dfe321"
REGISTRY = "https://registry-1.docker.io/v2/library/alpine"
IMAGES = {
    "api": dict(tag="prism-fixture-api:dev", workdir="app", files=("services/api/app.py", "services/api/settings.py",
                                                                   "services/api/requirements.txt"),
                python={"PyYAML": "5.3", "requests": "2.19.0"}, node={}),
    "web-dev": dict(tag="prism-fixture-web:dev", workdir="srv", files=("services/web/server.js",
                                                                       "services/web/package.json"),
                    python={}, node={"lodash": "4.17.15"}),
    "web-prod": dict(tag="prism-fixture-web:prod", workdir="srv", files=("services/web/server.js",
                                                                         "services/web/package.json"),
                     python={}, node={"lodash": "4.17.15"}),
}


def _get(url, token, accept=None):
    headers = {"Authorization": f"Bearer {token}"}
    if accept:
        headers["Accept"] = accept
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as response:
        return response.read()


def base_layer(cache):
    """Return (uncompressed layer tar bytes, base config dict) for alpine:3.12.0 linux/amd64."""
    cache.mkdir(parents=True, exist_ok=True)
    layer_path, config_path = cache / "alpine-3.12.0-amd64-layer.tar", cache / "alpine-3.12.0-amd64-config.json"
    if layer_path.exists() and config_path.exists():
        return layer_path.read_bytes(), json.loads(config_path.read_text())
    with urllib.request.urlopen("https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/"
                                "alpine:pull", timeout=60) as response:
        token = json.load(response)["token"]
    index_raw = _get(f"{REGISTRY}/manifests/{BASE_INDEX}", token,
                     "application/vnd.docker.distribution.manifest.list.v2+json")
    assert "sha256:" + hashlib.sha256(index_raw).hexdigest() == BASE_INDEX, "index digest mismatch"
    index = json.loads(index_raw)
    manifest_digest = next(m["digest"] for m in index["manifests"]
                           if m["platform"]["os"] == "linux" and m["platform"]["architecture"] == "amd64")
    manifest_raw = _get(f"{REGISTRY}/manifests/{manifest_digest}", token,
                        "application/vnd.docker.distribution.manifest.v2+json")
    assert "sha256:" + hashlib.sha256(manifest_raw).hexdigest() == manifest_digest, "manifest digest mismatch"
    manifest = json.loads(manifest_raw)
    config_raw = _get(f"{REGISTRY}/blobs/{manifest['config']['digest']}", token)
    assert "sha256:" + hashlib.sha256(config_raw).hexdigest() == manifest["config"]["digest"]
    (layer_meta,) = manifest["layers"]
    blob = _get(f"{REGISTRY}/blobs/{layer_meta['digest']}", token)
    assert "sha256:" + hashlib.sha256(blob).hexdigest() == layer_meta["digest"], "layer digest mismatch"
    layer = gzip.decompress(blob)
    config = json.loads(config_raw)
    assert "sha256:" + hashlib.sha256(layer).hexdigest() == config["rootfs"]["diff_ids"][0], "diff_id mismatch"
    layer_path.write_bytes(layer)
    config_path.write_text(json.dumps(config))
    return layer, config


def _add(archive, name, data, mode=0o644):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.mtime = 0
    archive.addfile(info, io.BytesIO(data))


def app_layer(repo, spec):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for relative in spec["files"]:
            _add(archive, f"{spec['workdir']}/{Path(relative).name}", (repo / relative).read_bytes())
        for name, version in spec["python"].items():
            metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode()
            _add(archive, f"usr/lib/python3.8/site-packages/{name}-{version}.dist-info/METADATA", metadata)
        for name, version in spec["node"].items():
            package = json.dumps(dict(name=name, version=version)).encode()
            _add(archive, f"{spec['workdir']}/node_modules/{name}/package.json", package)
    return buffer.getvalue()


def build(repo, name, cache):
    spec = IMAGES[name]
    base, base_config = base_layer(cache)
    app = app_layer(repo, spec)
    diff_ids = [base_config["rootfs"]["diff_ids"][0], "sha256:" + hashlib.sha256(app).hexdigest()]
    config = dict(architecture="amd64", os="linux", config=dict(WorkingDir=f"/{spec['workdir']}"),
                  rootfs=dict(type="layers", diff_ids=diff_ids),
                  history=[dict(created_by="alpine:3.12.0 base"), dict(created_by=f"COPY service files ({name})")])
    config_raw = json.dumps(config, sort_keys=True).encode()
    config_name = hashlib.sha256(config_raw).hexdigest() + ".json"
    manifest = [dict(Config=config_name, RepoTags=[spec["tag"]], Layers=["base/layer.tar", "app/layer.tar"])]
    target = repo / ".prism" / "images" / f"{name}.tar"
    target.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(target, "w", format=tarfile.USTAR_FORMAT) as archive:
        _add(archive, config_name, config_raw)
        _add(archive, "base/layer.tar", base)
        _add(archive, "app/layer.tar", app)
        _add(archive, "manifest.json", json.dumps(manifest).encode())
    return target


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("repo")
    parser.add_argument("--cache", default=str(Path(__file__).resolve().parents[2] / "build" / "fixture-cache"))
    parser.add_argument("--only", default=",".join(IMAGES))
    args = parser.parse_args()
    for name in args.only.split(","):
        print(build(Path(args.repo).resolve(), name, Path(args.cache)))


if __name__ == "__main__":
    main()
