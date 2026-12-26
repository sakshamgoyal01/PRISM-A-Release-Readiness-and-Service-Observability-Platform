#!/bin/bash
# Run from the candidate repository on a loopback-capable Apple Silicon Mac.
set -eu
case "${1:-}" in
  all-phases) exec bash tests/end_to_end/integrated-host.sh all-phases ;;
  integrated-cluster) exec bash tests/end_to_end/integrated-cluster.sh all-phases ;;
esac
repo=$(pwd -P)
work=$(mktemp -d)
export TMPDIR="$work/tmp" PRISM_HOME="$work/home" PRISM_TAUDIT_ORACLE="$repo/build/taudit-oracle/target/release/oracle"
export OPENAI_API_KEY='' ANTHROPIC_API_KEY='' PYTHONDONTWRITEBYTECODE=1
unset PYTHONPATH
mkdir -p "$TMPDIR" "$work/source" "$work/evidence"
rsync -a --exclude '*.egg-info' --exclude __pycache__ src fixtures tests tools README.md pyproject.toml "$work/source/"
cp -cR build/trivy-cache "$work/db"
cp -cR build/fixture-cache "$work/imagecache"
wheel=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$work"
echo "Evidence directory: $work"
shasum -a 256 "$wheel" | tee evidence/wheel.sha256
python3.13 -m venv venv
venv/bin/pip install "$wheel"
status=0
(cd source && "$work/venv/bin/python" -m unittest discover -v) >evidence/installed.log 2>&1 || status=1
bash source/tests/end_to_end/wheel_acceptance.sh "$work/venv/bin/python" >evidence/wheel.log 2>&1 || status=1
venv/bin/python source/tests/acceptance/run_acceptance.py --prism "$work/venv/bin/prism" --tools "$repo/build/tools/bin" --trivy-cache "$work/db" --fixture-cache "$work/imagecache" --work "$work/mono" --out "$work/mono-out" >evidence/mono.log 2>&1 || status=1
venv/bin/python source/tests/acceptance/phase3.py --work "$work/cli" --tools "$repo/build/tools/bin" >evidence/phase3.log
export PRISM_HOME="$work/cli/home"
rid=$(venv/bin/python -c 'import json;print(json.load(open("cli/expired.json"))["run_id"])')
venv/bin/prism show "$rid" >evidence/cli-show.txt || test "$?" = 2
for session in first restart; do
  venv/bin/prism ui --run "$rid" --port 18761 --no-browser >"evidence/$session.log" 2>&1 &
  pid=$!
  trap 'kill "$pid" 2>/dev/null || true' EXIT
  for i in {1..30}; do
    curl -fsS http://127.0.0.1:18761/_stcore/health >/dev/null 2>&1 && break
    kill -0 "$pid" || exit 1
    sleep 1
  done
  curl -fsS http://127.0.0.1:18761/_stcore/health >/dev/null
  open "http://127.0.0.1:18761/?run=$rid"
  cat evidence/cli-show.txt
  echo "Compare the rendered run ID, revision, snapshot, policy, expired waiver, coverage, decision and source line. Save screenshots in $work/evidence and type the displayed ID after agreement."
  read -r displayed
  test "$displayed" = "$rid"
  echo "$session $rid" >>evidence/browser-reviewed.txt
  kill "$pid"; wait "$pid" || true
  trap - EXIT
done
exit "$status"
