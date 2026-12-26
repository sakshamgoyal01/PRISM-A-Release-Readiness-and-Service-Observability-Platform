#!/bin/bash
set -eu
umask 077
repo=$(pwd -P)
mode=${1:-all}
case "$mode" in all|all-phases|pilot|fixtures|browser|regressions) ;; *) echo "Unknown retest mode: $mode" >&2; exit 2;; esac
source "$repo/tests/end_to_end/integrated-candidate.sh"
case "$mode" in pilot|all-phases)
  echo "2486eb78a628d9f7b504c4dbf2f76bb7a23e4cb0def0606897a7c4590e0bd425  dist/prism_platform-0.10.0rc1-py3-none-any.whl" | shasum -a 256 -c -
esac
work=$(mktemp -d)
echo "Private work directory $work"
unset PYTHONPATH PRISM_TEAM_TOKEN PRISM_GITHUB_INSTALLATION_TOKEN
export PRISM_HOME="$work/home" PRISM_TEAM_DB="$work/team.db" PRISM_TEST_WORKSPACE=1 OPENAI_API_KEY='' ANTHROPIC_API_KEY=''
mkdir "$work/release"
(cd "$repo" && rsync -a --exclude __pycache__ --exclude '*.egg-info' src tests tools fixtures deploy README.md pyproject.toml "$work/release/")
python3.13 -m venv "$work/product"
py="$work/product/bin/python"
"$py" -m pip install "$wheel" playwright
cd "$work"
res=0
run(){
  name=$1
  shift
  code=0
  "$@" > "$name.log" 2>&1 || code=$?
  echo "$name $code" | tee -a phase10-exits.txt
  if [ "$code" -ne 0 ]; then res=1; fi
}
if [ "$mode" = all-phases ] || [ "$mode" = pilot ]; then
  python3.13 -m venv "$work/base"
  "$work/base/bin/pip" install "$repo/dist/prism_platform-0.10.0rc1-py3-none-any.whl"
  unset PRISM_TEST_WORKSPACE
  run pilot-first "$py" release/tests/acceptance/pilot_first.py pilot-first
  run pilot "$py" release/tests/acceptance/phase9.py governance "$work/base/bin/python"
  run pilot-edges "$py" release/tests/acceptance/pilot_edges.py governance pilot-edges
  run combined "$py" release/tests/acceptance/combined_workspace.py governance combined
  run pilot-browser "$py" release/tests/acceptance/pilot_browser.py governance pilot-browser
  export PRISM_TEST_WORKSPACE=1
  if [ "$mode" = all-phases ]; then mode=all; fi
fi
if [ "$mode" = all ] || [ "$mode" = fixtures ]; then
  run worker "$py" release/tests/acceptance/continuous.py injected
  run http "$py" release/tests/acceptance/continuous.py tcp --http
  run edges "$py" release/tests/acceptance/collector_edges.py edges
  run gap-replay "$py" release/tests/acceptance/gap_replay.py gap-replay
  run access "$py" release/tests/acceptance/collection_access.py controls
  run manifest "$py" release/tests/acceptance/daemon_manifest.py release/deploy/collector/daemonset.yaml
  run nodes "$py" release/tests/acceptance/node_process.py nodes
fi
if [ "$mode" = all ] || [ "$mode" = browser ]; then
  for width in 1280 375; do run "chrome-$width" "$py" release/tests/acceptance/continuous_browser.py "browser-$width" "$width"; done
fi
if [ "$mode" = all ] || [ "$mode" = regressions ]; then
  cp -cR "$repo/build/trivy-cache" db
  cp -cR "$repo/build/trivy-cache" monodb
  cp -cR "$repo/build/fixture-cache" images
  run regressions bash "$repo/tests/end_to_end/integrated-regressions.sh" "$repo" "$work"
fi
exit "$res"
