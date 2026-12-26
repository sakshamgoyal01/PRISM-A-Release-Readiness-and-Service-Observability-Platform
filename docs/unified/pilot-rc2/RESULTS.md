# Scan-to-fix pilot candidate · 0.14.0rc2

The integrated checkout builds the [candidate wheel](../../../dist/prism_platform-0.14.0rc2-py3-none-any.whl). Its SHA-256 is `b73cb9bfb0a305a38adabdde4f35f5490afaa6230cb80a7ddf37272a91bd6ed4`. The [pilot guide](../PILOT-JOURNEY.md) covers the changed controls. Source, scans and test credentials remained local.

## Installed results

| Exercise | Observed | Result |
|---|---|---|
| Workspace, BLACKBOX, scan history and new pilot route tests | 27/27 passed. Includes two stores, owner/reviewer sign-in and sign-out, missing prerequisites, progress callback, per-finding consent and selected fix verification. | PASS |
| Large image scan | On a disposable copy of the retained report, 16/16 image targets completed alongside 17 discovery gaps and overall partial coverage. The UI showed 76 grouped pages. Filtered page two and its occurrence survived triage. JSON still exported all 2,028 review items. | PASS |
| Team handoff | The second reviewer could read the approved correction, owner and relative location. A changed assignee invalidated approval. Private notes and the checkout path were absent. Foreign-project access was denied. | PASS, installed routes |
| Recovery and operations | A project owner registered a plan, a reviewer approved it, and a drill submitted with the UTC controls recorded an RPO miss. Phase 6, 7, 8, synthetic pilot and combined backup/restore fixtures passed. | PASS, fixture sources |
| Full test discovery | 196/199 passed. Three runtime fixture tests stopped at listener creation. | UNVERIFIED for listener-dependent cases |
| Installed-wheel acceptance | 31/35 passed. Three provider HTTP stand-in assertions and one UI listener assertion remained open. | UNVERIFIED for listener-dependent cases |
| Fresh Chrome | The unified launcher and BLACKBOX browser driver stopped at loopback bind. No new browser screenshot was produced. | UNVERIFIED |
| First-time human use | Requires participants for developer, reviewer and on-call roles. | UNVERIFIED |

The handoff is a separate approved projection associated with the existing summary. Its fields include the assignee, rule, supported relative location and component identifiers, an allowlisted correction and the baseline to verify. The summary export keeps its original contract. Triage labels and notes stay private. Grouping affects presentation only. A different occurrence can have a different triage status and verification outcome.

## Reproduction

The build used Python 3.13.17 on Apple Silicon macOS, a clean temporary copy of the source, an offline dependency wheelhouse and a fresh environment outside the checkout. From the submission root:

```sh
repo=$(pwd -P)
work=$(mktemp -d)
mkdir "$work/release"
rsync -a --exclude __pycache__ --exclude '*.egg-info' src tests fixtures tools README.md pyproject.toml "$work/release/"
python3.13 -m venv "$work/product"
py="$work/product/bin/python"
(cd "$work" && SOURCE_DATE_EPOCH=1798156800 "$py" -m pip wheel --no-deps ./release -w "$work")
"$py" -m pip install "$repo/dist/prism_platform-0.14.0rc2-py3-none-any.whl"
cd "$work/release"
export PRISM_HOME="$work/private" PRISM_TEAM_DB="$work/team.db"
"$py" -m unittest tests.integration.test_pilot_journey tests.integration.test_workspace tests.integration.test_blackbox_journey tests.integration.test_history_and_rerun
"$py" -m unittest discover -v
bash tests/end_to_end/wheel_acceptance.sh "$py"
# Supply the retained report to check its actual counts on a disposable copy:
"$py" tests/acceptance/retained_image_review.py /absolute/path/to/report.json
```

For the open browser gates run `bash docs/unified/pilot-rc2/browser-retest.sh` from the submission root. This requires working loopback listeners, Chrome and a local runner with the Ubuntu 24.04 image. For the integrated host regression run `bash host-retest.sh all-phases` on the host with the reviewed scanner binaries and caches. The first-time user usability checks remain separate from these automated tests.
