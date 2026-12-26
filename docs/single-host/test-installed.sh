#!/usr/bin/env bash
# Run from the release checkout. Optional inputs: SCHOOL_REPORT and LEGACY_PYTHON.
set -eu
umask 077
root=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$root"
shasum -a 256 -c docs/single-host/wheel.sha256
work=$(mktemp -d)
echo "Evidence directory $work"
python3.13 -m venv "$work/product"
py="$work/product/bin/python"
"$py" -m pip install "$root/dist/prism_platform-0.15.0rc1-py3-none-any.whl" playwright
rsync -a --exclude '*.egg-info' --exclude __pycache__ src fixtures tests tools README.md pyproject.toml "$work/source/"
cd "$work/source"
unset PYTHONPATH PRISM_TEAM_TOKEN PRISM_GITHUB_INSTALLATION_TOKEN
export PRISM_HOME="$work/private" PRISM_TEAM_DB="$work/team.db" PATH="$work/product/bin:$PATH"
export PRISM_TEST_WORKSPACE=1 PRISM_TAUDIT_ORACLE="$root/build/taudit-oracle/target/release/oracle"
export OPENAI_API_KEY='' ANTHROPIC_API_KEY=''
failed=0
run() {
  local name=$1 result=0
  shift
  "$@" > "$work/$name.log" 2>&1 || result=$?
  echo "$name $result" | tee -a "$work/exit-codes.txt"
  if [ "$result" -ne 0 ]; then failed=1; fi
}
run version prism --version
run installed "$py" -m unittest discover -v
run wheel bash tests/end_to_end/wheel_acceptance.sh "$py"
for case in team_gateway singlehost phase4 phase5 phase6 phase7 phase7_delivery phase8 collector_edges gap_replay; do
  run "$case" "$py" "tests/acceptance/$case.py" "$work/fixture-$case"
done
if [ -n "${SCHOOL_REPORT:-}" ]; then
  run school "$py" tests/acceptance/retained_image_review.py "$SCHOOL_REPORT"
fi
if [ -n "${LEGACY_PYTHON:-}" ]; then
  run phase9 env -u PRISM_TEST_WORKSPACE "$py" tests/acceptance/phase9.py "$work/governance" "$LEGACY_PYTHON"
  run combined "$py" tests/acceptance/combined_workspace.py "$work/governance" "$work/combined"
fi
if [ -d "$root/build/trivy-cache/db" ] && [ -d "$root/build/tools/bin" ]; then
  cp -R "$root/build/trivy-cache" "$work/cache"
  run phase2 "$py" tests/acceptance/phase2.py --work "$work/paired" --tools "$root/build/tools/bin" --cache "$work/cache"
  run phase3 "$py" tests/acceptance/phase3.py --work "$work/policy" --tools "$root/build/tools/bin"
fi
exit "$failed"
