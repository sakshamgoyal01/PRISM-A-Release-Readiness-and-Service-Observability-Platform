#!/bin/bash
# From the submission root on a loopback-capable host with Chrome.
set -eu
umask 077
repo=$(pwd -P)
shasum -a 256 -c docs/unified/pilot-rc2/wheel.sha256
work=$(mktemp -d)
echo "Test results $work"
python3.13 -m venv "$work/product"
py="$work/product/bin/python"
"$py" -m pip install "$repo/dist/prism_platform-0.14.0rc2-py3-none-any.whl" playwright
rsync -a --exclude __pycache__ tests fixtures "$work/"
unset PYTHONPATH PRISM_TEAM_TOKEN PRISM_GITHUB_INSTALLATION_TOKEN
export OPENAI_API_KEY='' ANTHROPIC_API_KEY='' PRISM_TEST_WORKSPACE=1
cd "$work"
for width in 1280 375; do
    export PRISM_TEST_VIEWPORT=$width PRISM_HOME="$work/private-$width" PRISM_TEAM_DB="$work/team-$width.db"
    "$py" tests/acceptance/unified_browser.py "$work/workspace-$width"
    "$py" tests/acceptance/phase6_browser.py "$work/services-$width"
    "$py" tests/acceptance/phase8_browser.py "$work/recovery-$width"
done
# Requires a reachable local Docker engine with ubuntu:24.04 already provisioned.
"$py" tests/acceptance/blackbox_journey.py
