#!/bin/bash
set -eu
repo=$1
work=$2
cd "$work"
python="$work/product/bin/python"
unset PYTHONPATH PRISM_GITHUB_INSTALLATION_TOKEN
export PRISM_TEST_WORKSPACE=1 PRISM_TEAM_DB="$work/ui-team.db" PRISM_HOME="$work/home" OPENAI_API_KEY='' ANTHROPIC_API_KEY=''
export PRISM_TAUDIT_ORACLE="$repo/build/taudit-oracle/target/release/oracle"
result=0
run() {
  log=$1
  shift
  code=0
  "$@" > "$log.log" 2>&1 || code=$?
  echo "$log $code" | tee -a exits.txt
  if [ "$code" -ne 0 ]; then result=1; fi
}
run unified-access "$python" release/tests/acceptance/unified_access.py "$work/workspace-access"
run unified-browser "$python" release/tests/acceptance/unified_browser.py "$work/workspace-browser"
run source bash -c 'cd release && PYTHONPATH="$PWD/src" "$1" -m unittest discover -v' _ "$python"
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
