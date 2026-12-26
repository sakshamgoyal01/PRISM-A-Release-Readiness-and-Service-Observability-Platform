#!/usr/bin/env bash
# Run on a disposable host with loopback, Chrome, openssl and local Docker images.
set -eu
umask 077
mode=${1:-all}
case "$mode" in all|scanner|team|ci) ;; *) echo "Usage: bash retest.sh [all|scanner|team|ci]" >&2; exit 2;; esac
root=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$root"
shasum -a 256 -c docs/single-host/wheel.sha256
work=$(mktemp -d)
echo "Evidence directory $work"
python3.13 -m venv "$work/product"
py="$work/product/bin/python"
"$py" -m pip install "$root/dist/prism_platform-0.15.0rc1-py3-none-any.whl" playwright
rsync -a --exclude __pycache__ tests fixtures "$work/"
export PRISM_TEST_WORKSPACE=1 PRISM_HOME="$work/private" PRISM_TEAM_DB="$work/team.db"
unset PYTHONPATH PRISM_TEAM_TOKEN
export PATH="$work/product/bin:$PATH"
cd "$work"
failed=0
run() {
  local label=$1 rc=0
  shift
  "$@" >"$work/$label.log" 2>&1 || rc=$?
  echo "$label $rc" | tee -a "$work/exit-codes.txt"
  if [ "$rc" -ne 0 ]; then failed=1; fi
  last_rc=$rc
}
if [ "$mode" = scanner ] || [ "$mode" = all ]; then
  for width in 1280 375; do
    export PRISM_TEST_VIEWPORT=$width
    run "scanner-$width" "$py" tests/acceptance/unified_browser.py "$work/scan-$width"
  done
fi
if [ "$mode" = ci ] || [ "$mode" = all ]; then
  run ci "$py" tests/acceptance/blackbox_journey.py
fi
if [ "$mode" = team ] || [ "$mode" = all ]; then
  metrics=(docker compose -p "prismfixture$$" -f "$root/deploy/local/metrics/compose.yaml")
  trap '"${metrics[@]}" down --volumes' EXIT
  "${metrics[@]}" up -d --pull never
  run metrics-readiness "$py" tests/acceptance/metrics_readiness.py
  if [ "$last_rc" -ne 0 ]; then
    cat "$work/metrics-readiness.log" >&2
    "${metrics[@]}" ps >&2
    exit 1
  fi
  for width in 1280 375; do
    export PRISM_TEST_VIEWPORT=$width
    run "team-$width" "$py" tests/acceptance/singlehost_browser.py "$work/https-$width"
  done
fi
exit "$failed"
