#!/usr/bin/env bash
# Beginner launcher. Keep this checkout's setup and practice data together.
set -eu
umask 077
root=$(cd "$(dirname "$0")" && pwd -P)
cd "$root"
state="$root/.prism-start"
venv="$state/venv"

case "${1:-}" in
  ""|prism|prism-team|prism-worker) ;;
  *) echo "Usage: bash start.sh [prism|prism-team|prism-worker] [arguments]" >&2; exit 2 ;;
esac

if [ ! -x "$venv/bin/python" ]; then
  python=""
  for candidate in python3.13 python3.12 python3.11 python3; do
    if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
      python=$candidate
      break
    fi
  done
  if [ -z "$python" ]; then
    echo "Install Python 3.13, reopen Terminal and run this command again. See docs/START-HERE.md." >&2
    exit 1
  fi
  "$python" -m venv "$venv"
fi
if [ ! -f "$venv/.prism-installed" ]; then
  "$venv/bin/python" -m pip install -e "$root"
  touch "$venv/.prism-installed"
fi

export PRISM_PRACTICE=1
export PRISM_HOME="$state/private"
export PRISM_TEAM_DB="$state/team/team.db"
mkdir -p "$state/team"
demo="$state/practice-project"
workflow="$demo/.github/workflows/check.yml"
if [ ! -d "$demo" ]; then
  mkdir -p "$(dirname "$workflow")"
  cat > "$workflow" <<'YAML'
name: Practice
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - name: Check for ready file
        run: |
          if test -f ready.txt; then echo PASS; else echo FAIL; exit 1; fi
YAML
fi

if [ "$#" -eq 0 ]; then
  echo "Practice folder (copy this path into Scans): $demo"
  echo "Keep this terminal open. Press Control+C here to stop PRISM."
  exec "$venv/bin/prism" ui --port 0
fi
program=$1
shift
exec "$venv/bin/$program" "$@"
