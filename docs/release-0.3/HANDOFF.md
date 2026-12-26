# Release 0.3.4 handoff · Repository-wide scan

**Status:** 0.3.4 closes every finding from the independent 0.3.3 review: unsupported SAST languages now record coverage gaps, concurrent triage updates are serialized with a per-project interprocess lock, and damaged triage files (truncated JSON, invalid UTF-8, or invalid entry schema/field types) raise `TriageError` and are preserved without crashing the UI. Every 0.3.3, 0.3.2 and 0.3.1 correction is kept. Items marked UNVERIFIED are not demonstrated. Publication stays blocked until PRISM's own license is decided and the taudit question below is settled. Nothing was pushed or published, and no live AI credentials were used.

## Review response (0.3.3 → 0.3.4)

| Finding | Cause | Correction | Retest |
|---|---|---|---|
| High: mixed-language repo (`main.py` + `main.rs`) returned `PASS`, exit 0, coverage `complete` for `code.sast`. | Unsupported languages were recorded only in `check.notes`, not as coverage gaps. | `sast.run()` records `check.gap(...)` for each discovered in-scope language without PRISM SAST rules. | Real Semgrep on `main.py` + `main.rs`: `INCOMPLETE`, exit 3, `coverage: partial`, gap naming `rust`. Regression test `test_mixed_supported_and_unsupported_language_is_incomplete`. |
| Medium: overlapping triage updates lost a successful edit. | `triage.update()` did an unlocked read–modify–replace. | Per-project interprocess lock (`fcntl.flock` on `$PRISM_HOME/triage/<project_id>.lock`) wraps read–modify–replace. | `test_concurrent_updates_preserve_both_writes` (4 concurrent writers × 10 updates) retains all keys; independent 36-process retest passed. |
| Medium: damaged triage file (truncated JSON, invalid UTF-8, or invalid schema/field types) was silently treated as empty or crashed Streamlit before rendering the decision. | `triage.load()` swallowed `JSONDecodeError`, did not catch `UnicodeDecodeError`, and did not validate optional field types (`note`, `updated`). | `_read()` returns `{}` only on `FileNotFoundError`; invalid UTF-8, JSON, or schema raises `TriageError` (a `ValueError` subclass) and `update()` refuses to overwrite. `ui/app.py` catches `TriageError` and shows `st.error(...)` while rendering the saved run. | `test_damaged_triage_file_raises_and_is_not_overwritten` and `test_invalid_utf8_triage_shows_decision_and_preserves_file` (AppTest: 0 exceptions, decision shown, triage error shown, `b"\xff"` preserved). |

## Changes in 0.3.3

**Finding management.** Large runs (hundreds of image findings) were hard to work through.
- **Streamlit:** a decision banner and metrics, then tabs. The Findings tab filters by priority, check, triage status and folder, with search and sort; a compact table with multi-row selection; a detail panel beside it; triage of one, the selected, or all shown findings; CSV and JSON export of the filtered view.
- **CLI:** `prism findings RUN_ID` with the same filters (`--priority`, `--check`, `--status`, `--hide`, `--search`, `--sort`, `--limit`, `--detail`, `--format table|csv|json`), and `prism triage RUN_ID FINDING… --set STATUS [--note]`, or `--all-matching` with filters. Findings are referenced by number or a unique key prefix of at least 6 characters.
- **Triage store:** `$PRISM_HOME/triage/<project>.json` (directory mode 0700), keyed by finding key so it carries over to reruns. Statuses: open, in progress, accepted risk, false positive. Triage never changes the decision or exit code and is never sent to an AI provider.
- Shared filter logic in `prism/findings.py`, so the CLI and UI agree.

**Defects found by the live new-user install:**

| Defect | Cause | Correction | Retest |
|---|---|---|---|
| With Docker Desktop on macOS, every built image failed: Trivy could not reach the engine. | Scanners run under a private HOME, so Trivy can't see the Docker context; Docker Desktop has no `/var/run/docker.sock`. | `tools.engine_env()` passes the active context's `unix://` socket as `DOCKER_HOST`, unless `DOCKER_HOST` is already set. | Pre-fix wheel: all 3 built images failed. Final wheel: `api:dev` and `web:dev` complete, read from the local Docker engine. |
| On Apple Silicon, base-image vulnerabilities were listed again under each built image (192 instead of 96 image findings). | Base images are scanned for `linux/amd64` by default, locally built images are `linux/arm64`, so layer DiffIDs don't match. | A note names the mismatch and the fix, `[images] platform = "linux/arm64"`; the README documents it. | With the setting: 96 image findings, 48 inherited base findings on each built image. Integration test `test_built_image_platform_mismatch_is_explained`. |
| The stale-advisory message told users to run `prism tools update`. | Wrong command text. | Now `prism tools --update`. | Integration test asserts the text. |

README: the install uses `python3.13` (macOS's `python3` is 3.9 and pip refuses the wheel), and a "Managing many findings" section was added.

Live install record: [evidence/live-install.md](evidence/live-install.md).

## Review response (0.3.1 → 0.3.2)

| Finding | Cause | Correction | Retest |
|---|---|---|---|
| Review: in a clean environment, Semgrep's `--version` probe exited 2. PRISM reported missing-tool, skipped SAST and returned INCOMPLETE. | 0.3.1 gave Semgrep the CA bundle and offline settings only for the scan. The version probe in `tools.locate()` ran without them, and Semgrep loads CA trust anchors even for `--version`. | `tools.tool_env()` defines the variables a scanner needs for every invocation. The version probe and the scan both use it. A failed probe now reports the scanner's own error line, such as "ca-certs: empty trust anchors". | The reviewer's exact `env -i … prism scan "$T/sample" --checks code.sast --json`, with the installed 0.3.2, inside a sandbox with an unreadable Keychain, gives BLOCK, exit 2, 2 SAST findings (`services/api/app.py:9`, `services/web/server.js:5`); see [sast-clean-env-0.3.2.json](evidence/0.3.2/sast-clean-env-0.3.2.json). The same command with 0.3.1 in the same sandbox gives missing-tool and INCOMPLETE. |
| Found while scanning `~/PRISM`: SAST was INCOMPLETE because five files under `build/lib/` were reported as "Semgrep did not report scanning this file". | Semgrep reports an ignored directory once (`build/lib`), not each file inside it. PRISM matched only exact file paths. | A file inside a reported directory inherits that directory's skip reason, so built-in ignores are recorded as exclusions and repository ignores as gaps, as intended. | A `~/PRISM` copy with the installed 0.3.2 gives SAST CLEAN with 6 excluded files. The fake Semgrep now reports directories, as the real one does. |

New regression test: `AdapterFailures.test_semgrep_version_probe_gets_the_same_ca_bundle_as_the_scan`. Its fake Semgrep fails every invocation without `SSL_CERT_FILE`, as the real one does in a sandbox. The test fails against the 0.3.1 probe and passes on 0.3.2.

## Review response (0.3.0 → 0.3.1)

| Review finding | Cause | Correction | Retest |
|---|---|---|---|
| High: a SAST fix verified that never happened. An appended comment pushed `server.js` over the 2 MB limit, Semgrep scanned 0 files, and PRISM returned PASS with exit 0 and 1 resolved. | Semgrep skips files silently without `--verbose`. The comparison then resolved a finding when its file was present and the check "completed". | Semgrep runs with `--verbose`, which reports every skipped file and the reason. Every eligible file Semgrep did not scan becomes a `skipped` target, which is a gap and is never fix evidence. `scope.scanned` records Semgrep's own scanned list, and a SAST finding resolves only if its file is in it. `code.sast` is now version 2. | The reviewer's `retest.sh` on 0.3.1: INCOMPLETE, exit 3, `0 resolved, 1 unverified`, reason "larger than Semgrep's 2,000,000-byte limit; not analyzed". The UI shows the same result. |
| High: a Python lockfile hid a Node coverage gap. `package.json` plus `requirements.txt` gave PASS, exit 0. | Coverage gaps were computed per service, so any resolved target in the service satisfied the check. | Gaps are computed per service and ecosystem: a manifest's filename, falling back to Trivy's package type. Dependency findings resolve only if the rerun resolved that exact lockfile. `code.dependencies` is now version 2. | Mixed directory: INCOMPLETE, exit 3, gap "node dependencies of . (package.json) could not be resolved". Node-only control: unchanged at INCOMPLETE, exit 3. |
| Medium: taudit 1.3.3 mislabelled MIT. | My 0.3 notices used the license of commit `bb7ae189`, the source of the MIT port. The Phase 1 source inventory had already recorded that the 1.3.x releases are AGPL. | Notices, README, this handoff and the license PRISM records in each report now separate the two. The incorporated native code is MIT, from `bb7ae189`. The external taudit binary is AGPL-3.0-or-later for every accepted release; I checked `Cargo.toml` at tags v1.3.1 to v1.3.3. The minimum is raised to 1.3.1, because tag v1.3.0 does not exist. | `THIRD_PARTY_NOTICES.md` in the 0.3.1 wheel |

**The same defect class in other checks.** Gitleaks runs with a 10 MB per-file limit and doesn't list what it scanned, so a secret pushed over the limit would also have resolved falsely. Files over the limit are now `skipped` targets, which are gaps and never fix evidence; `code.secrets` is now version 2. The comparison's fallback for the remaining file checks now requires a complete target entry, a scanned-list entry, or (for secrets only) a completed check.

**Policy on files Semgrep skips:**

- **Coverage gaps (SAST becomes INCOMPLETE):** files over the size limit, parse failures, and files excluded by a `.semgrepignore` the repository supplies. Repository-controlled suppressions can't produce a green result.
- **Excluded, not gaps:** files on Semgrep's built-in ignore list (tests, minified and vendored code), when the repository has no `.semgrepignore`. Each is listed as an `excluded` target with a note, as PRISM's own `node_modules` exclusion is, and a finding in one can never be marked resolved.

Treating tests as a gap would make most repositories permanently INCOMPLETE. This is a policy choice; flipping it is a one-line change in `sast.py`.

**Semgrep CA trust anchors.** The reviewer needed `SSL_CERT_FILE` because Semgrep's engine aborted with "ca-certs: empty trust anchors" where the macOS Keychain was unreadable. 0.3.1 gave Semgrep `/etc/ssl/cert.pem` when `SSL_CERT_FILE` was unset, but only for the scan, not the version probe. 0.3.2 corrects this; see above.

**The reviewer's unverified items, now run on this Mac:**
- `tests.integration.test_runtime` from the reviewer's tree and venv: 5 of 5 pass.
- The reviewer's installed 0.3.0 Streamlit opened run `640bf212914b4e4f86ee93146dd849e3` in a real browser with BLOCK (140 high-priority, 222 findings). ![Reviewer run](evidence/ui-0.3.0-reviewer-run-640bf212.png)
- I used port 18548: port 18547 was held by an older Streamlit process (PID 97527, venv `tmp.K4eeHYtaZE`) that I didn't start, so I left it running.

## Artifact

| | |
|---|---|
| Wheel | `dist/prism_platform-0.3.4-py3-none-any.whl` (46 files, 245,256 bytes uncompressed) |
| SHA-256 | `2e1fbc677ca7b0dd2864bc2bea48550934954713f050f2a625fabb57a7382801` ([wheel.sha256](evidence/wheel.sha256)) |
| Built from | A clean `rsync` copy without `build/`, `dist/`, `.venv`, `reviewer/`, egg-info or caches, at `/tmp/prism-0.3.4-release/source`, with `python -m build --wheel` (Python 3.13). `src/prism` in the checkout is byte-identical to that copy. |
| Installed into | A fresh Python 3.13 venv at `/tmp/prism-0.3.4-release/venv`, outside the checkout; `pip check` passes. No dependency on `~/reference/taudit` or `~/PRISM`. |
| Platform | macOS 27.0.1, arm64; Docker Desktop |

The wheel contains only the `prism` package, `THIRD_PARTY_NOTICES.md`, `blackbox/PROVENANCE.md` and PRISM's Semgrep rules. It has no scanner binaries, fixtures, tests, taudit-mcp, mcpact or axiom code, and no license file or metadata (PRISM's license is undecided). The reviewed 0.3.0 to 0.3.3 wheels remain in `dist/`; their evidence is in [evidence/0.3.0/](evidence/0.3.0/), [evidence/0.3.1/](evidence/0.3.1/), [evidence/0.3.2/](evidence/0.3.2/) and [evidence/0.3.3/](evidence/0.3.3/).

## Scanners used

| Program | Version | Source | Verified | License of that release |
|---|---|---|---|---|
| Semgrep | 1.190.0 | `pip install semgrep` into `build/tools/semgrep-venv` | PyPI | LGPL-2.1-or-later |
| Gitleaks | 8.30.1 | darwin_arm64 release archive | `checksums.txt` | MIT |
| Trivy | 0.77.0 | macOS-ARM64 release archive | `checksums.txt` | Apache-2.0 |
| taudit | 1.3.3 | aarch64-macos release archive | `SHA256SUMS` | **AGPL-3.0-or-later** |

For the acceptance harness the binaries are in `build/tools/bin`, and Trivy advisory data is in `build/trivy-cache`. For the new-user run the same versions were installed live: Semgrep by `pipx`, Gitleaks and Trivy by Homebrew (system-wide), taudit by `cargo install --locked` from crates.io, and advisory data by `prism tools --update` (19.5 s, about 1.9 GB). The Docker engine is Docker Desktop.

**Open release question.** PRISM runs taudit as a separate, unmodified program and does not ship it. Whether PRISM may require, mirror or ship an AGPL binary, and on what terms, must be settled together with PRISM's own license. Upstream relicensed to MIT after 1.3.3 (commit `c1394bd`), but no MIT release exists yet.

## Commands

```bash
W=/tmp/prism-0.3.3-release; C=~/platform-for-release-intelligence-security-and-monitoring; PY=/opt/homebrew/bin/python3.13
rsync -a --exclude build --exclude dist --exclude .venv --exclude '*.egg-info' --exclude __pycache__ "$C/" "$W/source/"
$PY -m venv $W/buildenv && $W/buildenv/bin/pip install build && $W/buildenv/bin/python -m build --wheel --outdir $W/dist $W/source
$PY -m venv $W/venv && $W/venv/bin/pip install $W/dist/prism_platform-0.3.3-py3-none-any.whl && $W/venv/bin/pip check
$W/buildenv/bin/python $C/tests/acceptance/run_acceptance.py --prism $W/venv/bin/prism \
  --tools $C/build/tools/bin --trivy-cache $C/build/trivy-cache --work $W/work --out $W/out
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -t .
tests/end_to_end/wheel_acceptance.sh $PY
# New-user install with live installers (see evidence/live-install.md):
U=/tmp/prism-liveinstall/home
brew install pipx && brew reinstall gitleaks && brew upgrade trivy
HOME=$U pipx install semgrep; cargo install taudit --locked --root $U/.cargo-tools
PRISM_HOME=$U/.prism $U/.venvs/prism/bin/prism tools --update
PRISM_HOME=$U/.prism $U/.venvs/prism/bin/prism scan $U/final --json    # prism.toml: [images] platform = "linux/arm64"
```

| Command | Exit | Result |
|---|---|---|
| `prism tools` (harness, `PRISM_TOOLS_PATH` only) | 0 | All four scanners OK; engine NONE (the harness hides Docker and uses archives); advisories OK |
| `prism scan full/repo` | 2 | BLOCK, run `430b8803…`, 183 findings (106 high), coverage complete |
| `prism rerun 430b8803…` (fixes) | 2 | Run `9fb24534…`: 0 new, 173 persistent, 3 resolved, 7 unverified |
| `prism scan no-ci/repo` | 2 | BLOCK; pipeline checks not applicable; 174 non-pipeline keys identical to the full run |
| `prism scan degraded/repo` | 2 | BLOCK; code.sast, containers.images and runtime.passive incomplete, each with a specific gap |
| `prism scan polyglot/repo` | 2 | Exactly the six expected Go and Java SAST findings |
| Review: oversized `server.js`, then `prism rerun` | 3 | INCOMPLETE; the finding is unverified |
| Review: `package.json` and `requirements.txt` | 3 | INCOMPLETE; Node gap shown |
| `prism recommend` with no key | 4 | Exact missing-key message; no request |
| Unit and integration suite | 0 | 129 tests, 1 skipped (`PRISM_TAUDIT_ORACLE` not set) |
| `tests/end_to_end/wheel_acceptance.sh` | 0 | 35 passed, 0 failed |
| Real-tool acceptance harness | 0 | 86 PASS, 2 PASS*, 0 FAIL ([evidence/results.md](evidence/results.md)) |
| New user (0.3.3): `prism tools` after live installs | 0 | Semgrep 1.190.0 (pipx), Gitleaks 8.30.1 and Trivy 0.77.0 (Homebrew), taudit 1.3.3 (cargo), engine docker OK, advisories 0.1 days old |
| New user (0.3.3): `prism tools --update` | 0 | 19.5 s, about 1.9 GB of advisory data |
| New user (0.3.3): `prism scan` with local Docker engine images | 2 | BLOCK, run `99fe68d2…`, 157 findings; `api:dev` and `web:dev` read from the engine, 48 inherited base findings each ([JSON](evidence/0.3.3/live-install-engine-scan-0.3.3.json)) |
| New user: `prism rerun`, `prism findings`, `prism triage` (earlier 0.3.3 build) | 2 / 0 / 0 | 1 resolved after a fix; 192 findings triaged, 60 left open |
| Earlier reviews, not rerun for 0.3.3 (code unchanged) | | 0.3.2 reviewer clean-environment SAST: BLOCK, 2 findings; `~/PRISM` copy: SAST CLEAN with 6 excluded files |

PASS* marks an assertion that passed only through a documented correction of the pre-written expectation in [monorepo-expected.json](../../fixtures/reports/monorepo-expected.json):

- taudit names the unpinned GitLab image rule `unpinned_action`, not `floating_image` as expected.
- Fixing `write-all` also resolves taudit's own report of that same grant.

## Browser evidence

**Installed 0.3.3 Streamlit (new-user venv):** `prism ui --run 99fe68d20fff4faea87608e0d577aacf` opened the live-install engine run in a real browser. It showed "BLOCK — 95 high-priority finding(s) confirmed; coverage is partial (2 check(s) incomplete: containers.images, runtime.passive)". The findings table, filters and triage are covered by `tests/integration/test_streamlit_app.py`.

![Live-install engine run](evidence/0.3.3/ui-0.3.3-live-install-engine-run.png)

**Installed 0.3.2 Streamlit:** the reviewer-command run `e51ddc4b…` showed BLOCK with 2 findings and no missing-tool message ([screenshot](evidence/0.3.2/ui-0.3.2-clean-env-sast-run.png)).

**Installed 0.3.1 Streamlit; these screens are unchanged in 0.3.2:**
- The oldest run opened while seven newer runs existed. It showed BLOCK with 106 high-priority findings, coverage complete and 183 findings, with no secret on the page.
- The oversized-file rerun showed "INCOMPLETE — coverage is partial: 1 check(s) incomplete: code.sast", the gap "server.js: larger than Semgrep's 2,000,000-byte limit; not analyzed", and the comparison "0 new, 0 persistent, 0 resolved, 1 unverified" ([screenshot](evidence/0.3.1/ui-0.3.1-oversized-rerun-unverified.png)).

## Adapter provenance

| Adapter | Real tool | Mock (tests/fakes) | Not exercised |
|---|---|---|---|
| Discovery | Fixtures through the installed CLI | Parser and config-confinement unit tests | — |
| code.sast | Semgrep 1.190.0: Python, JavaScript, Go, Java; size-limit skip; ignored directories; clean-environment start-up in a sandbox | Built-in and repository ignore paths, crash, missing tool, missing CA bundle | TypeScript-specific syntax |
| code.secrets | Gitleaks 8.30.1 | Size-limit skip; exit code 1 for leaks | — |
| code.dependencies | Trivy 0.77.0: pip, npm, mixed-ecosystem gap | Stale and missing advisory DB | Real stale DB, other ecosystems |
| containers.config | Trivy: Dockerfiles, Kubernetes | — | — |
| containers.images | Trivy: remote by digest, archives, an inaccessible registry, local Docker Desktop engine, platform mismatch | `DOCKER_HOST` from the Docker context (fake docker) | Podman; Linux Docker engine; private registry with credentials |
| Finding management | `prism findings`, `prism triage` and the installed UI on live runs | Filter, sort, triage store and UI tests | — |
| runtime.passive | Real proxy and services through the installed CLI | — | HTTPS targets |
| gha.permissions | PRISM native | — | — |
| pipelines.taudit | taudit 1.3.3: GitHub Actions, GitLab CI | — | Azure Pipelines, Bitbucket, the Jenkins/CircleCI gap |
| Advice | Missing-key path from the CLI and UI | Local stand-in provider | Live providers (not permitted) |

## PASS / FAIL / UNVERIFIED

| Requirement | Status |
|---|---|
| One directory input; one report and run ID shared by the CLI and Streamlit | PASS |
| Monorepo discovery | PASS |
| SAST with real Semgrep; skipped files recorded; resolution needs Semgrep's scanned-file evidence | PASS |
| Default Semgrep start-up in a clean environment (the 0.3.1 review defect) | PASS (sandboxed; BLOCK, 2 findings) |
| Secrets with Gitleaks; values redacted; oversized files are gaps | PASS |
| Dependencies with Trivy; coverage per service and ecosystem; advisory freshness visible | PASS (stale/missing DB mock only) |
| Container config, base, deployment and built images with digests and consumers | PASS |
| Passive runtime with precise gaps (also run with the reviewer's tree on this Mac) | PASS |
| Pipelines via taudit plus the native check | PASS |
| Repository without CI keeps every other check | PASS |
| Degraded run keeps running other checks | PASS |
| Fix verification: only real fixes resolve; moves persist; lost or skipped coverage is unverified | PASS* (taudit correction) |
| Both review false passes | PASS (INCOMPLETE, exit 3, unverified) |
| Older run opens while newer runs exist (0.3.1, and the reviewer's 0.3.0 run); exact run ID opens in 0.3.2 | PASS |
| AI advice: no request without a key; approval; redaction | PASS |
| Wheel from a clean copy, fresh install, `pip check` | PASS |
| Third-party notices with version-correct scanner licenses | PASS |
| Built images from a local Docker engine | PASS (Docker Desktop, macOS arm64) |
| Built images from Podman | UNVERIFIED |
| Finding management: filter, sort, triage and export in the CLI and UI | PASS |
| New-user install with live installers (brew, pipx, cargo, `prism tools --update`) | PASS |
| Private registry with credentials | UNVERIFIED |
| taudit Azure, Bitbucket and the Jenkins/CircleCI gap | UNVERIFIED |
| Linux and Intel macOS | UNVERIFIED |
| Publication | BLOCKED: PRISM license undecided; taudit AGPL binary question open |

## Files changed in 0.3.4

- `src/prism/scan/checks/sast.py`: unsupported in-scope languages record coverage gaps (`check.gap(...)`).
- `src/prism/storage/triage.py`: per-project `fcntl.flock` around read–modify–replace; `TriageError` on invalid UTF-8, JSON, or entry schema/field types (`note`, `updated`); damaged files are preserved.
- `src/prism/ui/app.py`: catches `TriageError` on load and save and shows `st.error(...)` while rendering the saved run.
- **Tests:** `tests/unit/test_triage.py` (concurrent writers, damaged/UTF-8/schema errors), `tests/integration/test_streamlit_app.py` (`test_invalid_utf8_triage_shows_decision_and_preserves_file`), `tests/integration/test_repository_scan.py` (`test_mixed_supported_and_unsupported_language_is_incomplete`).
- Version 0.3.4 in `pyproject.toml`, `src/prism/__init__.py`, `README.md` and both acceptance scripts; `docs/release-0.3/HANDOFF.md` and `docs/release-0.3/evidence/`.

## Files changed in 0.3.3

- **New:** `src/prism/findings.py` (shared filter, sort and export), `src/prism/storage/triage.py` (local triage store).
- `src/prism/ui/app.py`: the tabbed layout, findings table, filters, detail panel, triage and export.
- `src/prism/cli/main.py`: `prism findings` and `prism triage`; a closed pipe exits quietly.
- `src/prism/scan/tools.py`: `engine_env()`.
- `src/prism/scan/checks/containers.py`: passes `engine_env` to Trivy; the platform-mismatch note.
- `src/prism/scan/checks/trivy.py`: `prism tools --update` in the stale-advisory message.
- **Tests:** `tests/unit/test_triage.py`, `tests/unit/test_findings_view.py`, `tests/unit/test_engine_env.py`, `tests/integration/test_findings_cli.py`; updates to `tests/integration/test_streamlit_app.py`, `tests/integration/test_repository_scan.py` and `tests/fakes/fake_tool.py`.
- **Docs:** `README.md` (Python 3.13 install, "Managing many findings", `[images] platform`), this handoff, `docs/release-0.3/evidence/`.
- Version 0.3.3 in `pyproject.toml`, `src/prism/__init__.py`, `README.md` and both acceptance scripts.

## Files changed in 0.3.2

- `src/prism/scan/tools.py`: `tool_env()` is shared by the version probe and the scan; a failed probe reports the scanner's error line.
- `src/prism/scan/checks/sast.py`: uses `tool_env()`; files inside an ignored directory inherit its skip reason.
- `tests/fakes/fake_tool.py`: the fake Semgrep reports ignored directories and can require a CA bundle.
- `tests/integration/test_repository_scan.py`: the version-probe test and a nested ignored-directory case.
- Version 0.3.2 in `pyproject.toml`, `src/prism/__init__.py`, `README.md` and both acceptance scripts.

## Files changed in 0.3.1

- **Adapters:**
  - `src/prism/scan/checks/sast.py`: `--verbose`, per-file skipped and excluded targets, `scope.scanned`, the CA bundle.
  - `src/prism/scan/checks/dependencies.py`: coverage per service and ecosystem.
  - `src/prism/scan/checks/secrets.py`: size-limit targets.
  - `src/prism/scan/checks/__init__.py`: `counts_as_gap`.
- **Comparison:** `src/prism/contracts/compare.py` requires positive scan evidence before resolving.
- **Scanner metadata:** `src/prism/scan/tools.py` has the taudit license and the 1.3.1 minimum.
- **Docs:** `THIRD_PARTY_NOTICES.md`, `README.md`, `docs/release-0.3/report-contract.md` and the 0.3.1 version bump.
- **Tests:**
  - `tests/integration/test_repository_scan.py`: six new `FixEvidence` tests;
  - `tests/fakes/fake_tool.py`: the fakes honour the size limits and Semgrep's ignore list;
  - `tests/acceptance/run_acceptance.py`: a real-tool `review` scenario;
  - `tests/integration/test_streamlit_app.py`: a UI "Run checks" test.
