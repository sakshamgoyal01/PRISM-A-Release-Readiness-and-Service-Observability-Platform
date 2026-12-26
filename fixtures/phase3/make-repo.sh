#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
cp -R "$here/tree/." "$1/"
cd "$1"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME=Fixture GIT_COMMITTER_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.invalid GIT_COMMITTER_EMAIL=fixture@example.invalid
export GIT_AUTHOR_DATE=2026-12-01T00:00:00Z GIT_COMMITTER_DATE=2026-12-01T00:00:00Z
git init -q -b main
git add .
git -c commit.gpgsign=false commit -qm baseline
git rev-parse HEAD
