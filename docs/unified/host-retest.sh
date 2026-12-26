#!/bin/bash
# From the submission root, on a loopback-capable Mac with Python 3.13 and Chrome.
set -eu
group=${1:-all}
case "$group" in
  all|first-use|team-browser|regressions) ;;
  *) echo "Usage: bash docs/unified/host-retest.sh [all|first-use|team-browser|regressions]" >&2; exit 2 ;;
esac
repo=$(pwd -P)
work=$(mktemp -d)
wheel="$repo/dist/prism_platform-0.11.0rc2-py3-none-any.whl"
expected=3d7eeb88fc93f211253eb28207a5cdb06872c3769cdcd05132e7bdea14f18675
echo "$expected  $wheel" | shasum -a 256 -c -
echo "Evidence directory $work"
unset PYTHONPATH PRISM_GITHUB_INSTALLATION_TOKEN
export PRISM_TEST_WORKSPACE=1 PRISM_TEAM_DB="$work/ui-team.db" PRISM_HOME="$work/home" OPENAI_API_KEY='' ANTHROPIC_API_KEY=''
export PRISM_TAUDIT_ORACLE="$repo/build/taudit-oracle/target/release/oracle"
mkdir "$work/release"
rsync -a --exclude '*.egg-info' --exclude __pycache__ src tests fixtures tools README.md pyproject.toml "$work/release/"
python3.13 -m venv "$work/product"
"$work/product/bin/pip" install "$wheel" playwright
cp -cR build/trivy-cache "$work/db"
cp -cR build/trivy-cache "$work/monodb"
cp -cR build/fixture-cache "$work/images"
cd "$work"
python="$work/product/bin/python"
result=0
run() {
  log=$1
  shift
  case "$group/$log" in
    all/*|first-use/unified-*|first-use/narrow-unified|team-browser/phase4|team-browser/phase5|team-browser/phase*-browser|team-browser/narrow-prepare*|team-browser/narrow-release|team-browser/narrow-infra|team-browser/narrow-services|team-browser/narrow-incidents|team-browser/narrow-recovery|regressions/source|regressions/installed|regressions/wheel|regressions/monorepo) ;;
    *) return 0 ;;
  esac
  code=0
  "$@" > "$log.log" 2>&1 || code=$?
  echo "$log $code" | tee -a exits.txt
  if [ "$code" -ne 0 ]; then result=1; fi
}
run unified-access "$python" release/tests/acceptance/unified_access.py "$work/workspace-access"
run unified-browser "$python" release/tests/acceptance/unified_browser.py "$work/workspace-browser"
run source bash -c 'cd "$1" && "$1/.venv/bin/python" -m unittest discover -v' _ "$repo"
run installed bash -c 'cd release && "$1" -m unittest discover -v' _ "$python"
run wheel bash release/tests/end_to_end/wheel_acceptance.sh "$python"
run phase2 "$python" release/tests/acceptance/phase2.py --work "$work/p2" --tools "$repo/build/tools/bin" --cache "$work/db"
run phase3 "$python" release/tests/acceptance/phase3.py --work "$work/p3" --tools "$repo/build/tools/bin"
run phase4 "$python" release/tests/acceptance/phase4.py "$work/p4"
run phase4-browser "$python" release/tests/acceptance/phase4_browser.py "$work/p4" "$work/product" "$work/p4-browser"
run phase5 "$python" release/tests/acceptance/phase5.py "$work/acceptance"
run phase5-browser "$python" release/tests/acceptance/phase5_browser.py "$work/acceptance" "$work/product" "$work/p5-browser"
run phase6-first "$python" release/tests/acceptance/phase6.py "$work/sentinel-first" --first
run phase6 "$python" release/tests/acceptance/phase6.py "$work/sentinel"
run phase6-browser "$python" release/tests/acceptance/phase6_browser.py "$work/browser"
run phase7-first "$python" release/tests/acceptance/phase7_first.py "$work/backups"
run phase7 "$python" release/tests/acceptance/phase7.py "$work/sre"
run phase7-delivery "$python" release/tests/acceptance/phase7_delivery.py "$work/delivery"
run phase7-browser "$python" release/tests/acceptance/phase7_browser.py "$work/sre-browser"
run phase8 "$python" release/tests/acceptance/phase8.py "$work/recovery"
run phase8-browser "$python" release/tests/acceptance/phase8_browser.py "$work/recovery-browser"
run monorepo "$python" release/tests/acceptance/run_acceptance.py --prism "$work/product/bin/prism" --tools "$repo/build/tools/bin" --trivy-cache "$work/monodb" --fixture-cache "$work/images" --work "$work/mono" --out "$work/mono-out"
export PRISM_TEST_VIEWPORT=375
run narrow-unified "$python" release/tests/acceptance/unified_browser.py "$work/narrow-workspace"
run narrow-prepare4 "$python" release/tests/acceptance/phase4.py "$work/narrow-p4"
run narrow-release "$python" release/tests/acceptance/phase4_browser.py "$work/narrow-p4" "$work/product" "$work/narrow-release"
run narrow-prepare5 "$python" release/tests/acceptance/phase5.py "$work/narrow-p5"
run narrow-infra "$python" release/tests/acceptance/phase5_browser.py "$work/narrow-p5" "$work/product" "$work/narrow-infra"
run narrow-services "$python" release/tests/acceptance/phase6_browser.py "$work/narrow-services"
run narrow-incidents "$python" release/tests/acceptance/phase7_browser.py "$work/narrow-incidents"
run narrow-recovery "$python" release/tests/acceptance/phase8_browser.py "$work/narrow-recovery"
exit "$result"
