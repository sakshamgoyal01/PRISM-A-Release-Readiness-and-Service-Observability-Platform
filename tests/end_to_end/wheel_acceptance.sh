#!/bin/bash
# Phase 1 acceptance from an installed wheel. Uses only the installed `prism`
# entry point, a fresh virtualenv, a private PRISM_HOME and copies of fixtures.
# Provider calls go to a local stand-in server; no real provider is contacted.
#
# Usage: tests/end_to_end/wheel_acceptance.sh [PYTHON]   (default python3)
# Env:   KEEP=1 keeps the work directory; UI_PORT (default 8765).
set -u
PYTHON=${1:-python3}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/prism-acceptance.XXXXXX")
UI_PORT=${UI_PORT:-8765}
PASSED=0; FAILED=0
pass() { PASSED=$((PASSED + 1)); echo "PASS  $1"; }
fail() { FAILED=$((FAILED + 1)); echo "FAIL  $1"; }
check() { local label=$1; shift; if "$@" >/dev/null 2>&1; then pass "$label"; else fail "$label"; fi; }
cleanup() {
  [ -n "${UI_PID:-}" ] && kill "$UI_PID" 2>/dev/null
  [ -n "${STANDIN_PID:-}" ] && kill "$STANDIN_PID" 2>/dev/null
  chmod -R u+rw "$WORK" 2>/dev/null
  [ "${KEEP:-0}" = 1 ] && echo "Work directory kept: $WORK" || rm -rf "$WORK"
}
trap cleanup EXIT

echo "== Build wheel from a clean copy"
rsync -a --exclude build --exclude dist --exclude .venv --exclude '*.egg-info' --exclude __pycache__ \
  "$REPO/" "$WORK/source/"
"$PYTHON" -m pip wheel "$WORK/source" --no-deps -w "$WORK/dist" -q || { echo "wheel build failed"; exit 1; }
WHEEL=$(ls "$WORK"/dist/prism_platform-*.whl)
echo "Wheel: $WHEEL"
check "wheel ships notices and provenance" sh -c "unzip -l '$WHEEL' | grep -q prism/THIRD_PARTY_NOTICES.md && unzip -l '$WHEEL' | grep -q prism/blackbox/PROVENANCE.md"
check "wheel contains no Rust, binaries or upstream checkout" sh -c "! unzip -l '$WHEEL' | grep -Eq '\.rs$|\.so$|taudit-'"

echo "== Clean install"
"$PYTHON" -m venv "$WORK/venv" && "$WORK/venv/bin/pip" install -q "$WHEEL" || { echo "install failed"; exit 1; }
export PATH="$WORK/venv/bin:/usr/bin:/bin" PRISM_HOME="$WORK/home" OPENAI_API_KEY= ANTHROPIC_API_KEY= PRISM_PROVIDER_ENDPOINT=
# These cases cover the native GitHub Actions permission check; the repository-wide
# scan with real scanners is covered by tests/acceptance/run_acceptance.py.
export PRISM_CHECKS=gha.permissions
unset PYTHONPATH PRISM_TOOLS_PATH
cd "$WORK"
check "no taudit executable on PATH" sh -c "! command -v taudit"
check "prism imported from the installed wheel" sh -c "python -c 'import prism,sys; sys.exit(\"site-packages\" not in prism.__file__)'"
check "prism --version" sh -c "prism --version | grep -q 'prism 0.15.0rc1'"
prism init >/dev/null
cp -R "$REPO/fixtures/repositories" "$WORK/repos"

echo "== Decisions"
for case in clean:0 job-override:1 broad-workflow:2 malformed-yaml:3 unsupported-context:3 omitted-default:1 no-workflows:3; do
  name=${case%%:*}; want=${case##*:}
  prism scan "repos/$name" >"$WORK/$name.out"; got=$?
  [ "$got" = "$want" ] && pass "scan $name exits $want" || fail "scan $name exits $want (got $got)"
done
check "finding names job, file and line" grep -q "deploy.yml:3  gha.permissions.write-all" broad-workflow.out
check "unknown context is reported" grep -q "UNKNOWN   .github/workflows/deploy.yml job 'dynamic'" unsupported-context.out
check "omitted default is unknown" grep -q "repository or organization default" omitted-default.out

echo "== Scan, inspect, fix, rerun"
prism scan repos/verify-fix --json >base.json
BASE=$(python -c "import json;print(json.load(open('base.json'))['run_id'])")
check "baseline saved privately" sh -c "test \"\$(stat -f %Lp home/runs/$BASE/report.json 2>/dev/null || stat -c %a home/runs/$BASE/report.json)\" = 600"
check "show reopens the run" sh -c "prism show $BASE | grep -q 'run $BASE'"
WF=repos/verify-fix/.github/workflows/deploy.yml
cp "$WF" original.yml
status() { python -c "import json,sys;r=json.load(open(sys.argv[1]));print([e['status'] for e in r['comparison']['findings'] if e['rule']=='gha.permissions.write-all'][0])" "$1"; }
{ printf '# shifted\n\n'; cat original.yml; } >"$WF"
prism scan repos/verify-fix --baseline "$BASE" --json >moved.json
check "line move keeps identity (persistent)" test "$(status moved.json)" = persistent
sed 's/permissions: write-all/permissions: read-all/' original.yml >"$WF"
prism scan repos/verify-fix --baseline "$BASE" --json >fixed.json; fixed_exit=$?
check "corrected configuration resolves" test "$(status fixed.json)" = resolved
check "fixed rerun passes" test "$fixed_exit" = 0
cp original.yml "$WF"; chmod 000 "$WF"
prism scan repos/verify-fix --baseline "$BASE" --json >lost.json
check "lost coverage is unverified" test "$(status lost.json)" = unverified
chmod 644 "$WF"
sed 's/permissions: write-all/permissions: read-all/' original.yml >"$WF"
check "prism rerun reports RESOLVED" sh -c "prism rerun $BASE | grep -q RESOLVED"
check "prism compare works on saved runs" sh -c "prism compare $BASE \$(python -c \"import json;print(json.load(open('fixed.json'))['run_id'])\") | grep -q '1 resolved'"

echo "== Earlier report format"
mkdir -p "home/runs/$(printf 'c%.0s' {1..32})"
printf '{"schema":1,"id":"%s","created":"2026-01-01T00:00:00+00:00","decision":"REVIEW","counts":{},"incomplete":[],"findings":[{"rule":"workflow.write-all","priority":"review","file":".github/workflows/ci.yml","line":2,"evidence":"Workflow declares write-all permissions."}]}' "$(printf 'c%.0s' {1..32})" >"home/runs/$(printf 'c%.0s' {1..32})/report.json"
check "prototype report opens read-only" sh -c "prism show $(printf 'c%.0s' {1..32}) | grep -q 'Earlier report format'"

echo "== Recommendations"
prism scan repos/job-override --json >advice.json
RUN=$(python -c "import json;print(json.load(open('advice.json'))['run_id'])")
prism recommend "$RUN" --provider openai --model test-model 2>missing.err; missing_exit=$?
check "missing key: exact message" grep -q "No API key configured for the selected provider. Recommendations and solutions cannot be generated." missing.err
check "missing key: exits 4" test "$missing_exit" = 4
check "missing key: scanning still works" sh -c "prism rerun $RUN >/dev/null; test \$? = 1"
cat >standin.py <<'EOF'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        open("captured.json", "ab").write(body + b"\n")
        code = 500 if self.path.endswith("/error") else 200
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.end_headers()
        if code == 200:
            self.wfile.write(json.dumps({"choices": [{"message": {"content": "Set packages: read."}}]}).encode())
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
STANDIN_PORT=$((UI_PORT + 1))
python standin.py "$STANDIN_PORT" & STANDIN_PID=$!
sleep 1
export OPENAI_API_KEY=sk-standin PRISM_PROVIDER_ENDPOINT="http://127.0.0.1:$STANDIN_PORT/v1"
prism recommend "$RUN" --provider openai --model test-model >preview.out
TOKEN=$(sed -n 's/^Approval token: //p' preview.out)
check "preview sends nothing" test ! -e captured.json
check "send without approval is refused" sh -c "! prism recommend $RUN --provider openai --model test-model --send"
check "approved send returns suggestions" sh -c "prism recommend $RUN --provider openai --model test-model --send --approve $TOKEN | grep -q 'Set packages: read.'"
check "outbound body excludes paths, job names and project" sh -c "test -s captured.json && ! grep -Eq 'job-override|release.yml|publish|$WORK|\.github' captured.json"
export PRISM_PROVIDER_ENDPOINT="http://127.0.0.1:$STANDIN_PORT/error"
prism recommend "$RUN" --provider openai --model test-model --send --approve "$TOKEN" 2>provider.err
check "provider error is explained" grep -q "returned HTTP 500" provider.err
export OPENAI_API_KEY= PRISM_PROVIDER_ENDPOINT=

echo "== Streamlit from the installed package"
prism ui --no-browser --port "$UI_PORT" --run "$BASE" >ui.log 2>&1 & UI_PID=$!
for _ in $(seq 1 30); do curl -sf "http://127.0.0.1:$UI_PORT/_stcore/health" >/dev/null && break; sleep 1; done
check "UI health on loopback" curl -sf "http://127.0.0.1:$UI_PORT/_stcore/health"
check "UI prints run URL" grep -q "?run=$BASE" ui.log
check "UI listens on 127.0.0.1 only" sh -c "grep -q '127.0.0.1:$UI_PORT' ui.log"

echo
echo "Passed $PASSED, failed $FAILED"
[ "$FAILED" = 0 ]
