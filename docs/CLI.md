# CLI guide

**Private team deployment:** [Install the team host, invite a reviewer and monitor a service](single-host/START.md). Start the installed HTTPS team workspace and collector with `prism-host`. Use `prism ui --port 0` for private scans.

Install the wheel and activate its virtual environment using the [first-run guide](unified/FIRST-RUN.md). Use `prism` for private scans, `prism-team` for the shared service, and `prism-worker` for unattended collection. Each command supports `--help`.

## Try a scan and verify a fix

This example uses a temporary repository and private report store. It needs the installed CLI and its native GitHub Actions permission check.

```sh
demo=$(mktemp -d)
export PRISM_HOME="$demo/reports"
mkdir -p "$demo/project/.github/workflows"
cat > "$demo/project/.github/workflows/build.yml" <<'YAML'
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ready
YAML
prism scan "$demo/project" --checks gha.permissions
```

Expect **BLOCK** at the workflow permission declaration. Copy the run ID printed by the scan. Set it below, narrow the permission, and rerun against that baseline in the same terminal.

```sh
RUN_ID=replace_with_your_run_id
python - "$demo/project/.github/workflows/build.yml" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
path.write_text(path.read_text().replace("permissions: write-all", "permissions: read-all"))
PY
prism rerun "$RUN_ID"
```

Expect **PASS** for the selected check and one resolved finding. The original run still records the blocker. Open either run with `prism ui --run RUN_ID --port 0`, substituting its ID. Use the same `PRISM_HOME` as the scan.

## Command reference

Replace uppercase arguments below with your values.

| Task | Command |
| --- | --- |
| Initialize private storage | `prism init` |
| Check scanner versions and advisory readiness | `prism tools` |
| Provision the Trivy advisory cache with network access | `prism tools --update` |
| Scan a project, archive or selected checks | `prism scan PATH` or `prism scan PATH --checks code.secrets,code.dependencies` |
| Apply a release policy and baseline | `prism scan PATH --policy POLICY.json --environment production --baseline RUN_ID` |
| Review infrastructure | `prism scan PLAN.json --infrastructure --policy POLICY.json --environment production` |
| Record local test traffic for a configured service | `prism observe SERVICE --project PATH` |
| List runs or reopen a report | `prism runs`, `prism show RUN_ID --json`, `prism ui --run RUN_ID --port 0` |
| Find the evidence behind high-priority items | `prism findings RUN_ID --priority high --sort location --detail` |
| Export filtered findings | `prism findings RUN_ID --status open --format csv > findings.csv` |
| Record private triage | `prism triage RUN_ID 1 --set in-progress --note "Owner reviewing"` |
| Verify a fix or compare saved reports | `prism rerun RUN_ID` or `prism compare BASELINE_ID RERUN_ID` |
| Check model providers or preview advice | `prism providers` or `prism recommend RUN_ID --provider openai --model MODEL_ID` |
| Send an approved advice preview | Repeat the recommendation command with `--send --approve TOKEN` using its preview token. |
| Configure projects and access | `prism-team project WORKSPACE PROJECT OWNER/REPO`, `prism-team person NAME`, `prism-team grant WORKSPACE PROJECT NAME ROLE` |
| Run scheduled collection once | `prism-worker --db PATH_TO_TEAM_DB --once` |

## Scan exit codes

| Code | Meaning |
| --- | --- |
| 0 | PASS |
| 1 | REVIEW |
| 2 | BLOCK |
| 3 | INCOMPLETE |
| 4 | Command error |

Capture the scan's exit code immediately in automation. The JSON report includes coverage as well as the decision. A BLOCK can include incomplete checks, and recording triage leaves the policy decision intact.
