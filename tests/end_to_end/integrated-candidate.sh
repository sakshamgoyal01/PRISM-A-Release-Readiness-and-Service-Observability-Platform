# Source from the checkout root. Check the release artifact before installation.
version=$(python3.13 -c 'import tomllib; print(tomllib.load(open("pyproject.toml","rb"))["project"]["version"])')
wheel="$(pwd -P)/dist/prism_platform-${version}-py3-none-any.whl"
manifest="docs/unified/pilot-rc2/wheel.sha256"
test "$(awk '{print $2}' "$manifest")" = "dist/$(basename "$wheel")" || {
    echo "Candidate checksum does not name the root project version $version." >&2
    exit 1
}
shasum -a 256 -c "$manifest"
