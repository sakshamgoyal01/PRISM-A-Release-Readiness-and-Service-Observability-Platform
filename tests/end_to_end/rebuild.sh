#!/bin/bash
# Build from a fresh temporary copy with the same recorded wheel timestamp.
set -eu
repo=$(pwd -P)
source "$repo/tests/end_to_end/integrated-candidate.sh"
work=$(mktemp -d)
export SOURCE_DATE_EPOCH=1798156800
mkdir -p "$work/release" "$work/wheels"
rsync -a --exclude '*.egg-info' --exclude __pycache__ src README.md pyproject.toml "$work/release/"
# The released wheel embeds the README from the release date.
cp "$repo/packaging/${version}-README.md" "$work/release/README.md"
cd "$work"
python3.13 -m venv builder
builder/bin/python -m pip wheel --no-deps ./release -w wheels
wheel=$(basename "$wheel")
shasum -a 256 "wheels/$wheel"
cmp "wheels/$wheel" "$repo/dist/$wheel"
echo "Byte-identical wheel $work/wheels/$wheel"
