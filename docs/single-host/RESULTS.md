# Single-host candidate verification

**Automated host acceptance passed for PRISM 0.15.0rc1. Production sign-off awaits the two-device review.** The final Mac retest (`tmp.qh9Tk78Avg`) exited 0. All six checks passed: scanner Chrome at 1280 and 375 px, Docker CI fail/fix, live metrics readiness, and team HTTPS Chrome at both widths. The team journey exercised direct Prometheus and Grafana-backed reads, collector pause and recovery, restart, saved evidence and denial of the reviewer’s direct export after revocation. The wheel checksum matched. The separate installed suite passed all 15 steps, including 203/203 installed tests and 35/35 wheel acceptance checks.

The two-device check still needs a reviewer on a separate device using the private host address and a trusted certificate. Earlier runs identified a fixture networking issue and two browser test locator issues. The tables below describe the earlier restricted-environment run. [Initial host retest report](../../reviewer/host-retest-0.15.0rc1-results.md)

| Build | Verified identity |
| --- | --- |
| Artifact | `dist/prism_platform-0.15.0rc1-py3-none-any.whl` |
| SHA-256 | `fd2e09c1af6bccf64d4c356c75ef90004e61d37dd07c55a6d0b9b22f54163936` |
| Inputs | Current integrated checkout based on 0.14.0rc2. No Git metadata available. All 85 packaged PRISM files matched source, wheel and fresh installation byte for byte. |
| Environment | macOS 27.0.1 arm64, Python 3.13.17, Uvicorn 0.58.0. Clean temporary build copy, separate virtual environment, offline dependency wheelhouse. Installed `pip check` passed. |
| Real scanner binaries | Semgrep 1.190.0, Gitleaks 8.30.1, Trivy 0.77.0, taudit 1.3.3. Copied advisory snapshot dated 2026-12-24T13:16:52.923147631Z. |

## Product changes

The scanner remains a private loopback workspace. The earlier release already had browser upload controls, grouped findings, retained triage state, fix comparison and explicit sharing. Its team server used basic browser authentication and a development listener. Endpoint setup only added and tested sources. An active fetch could block unrelated SQLite transactions.

The candidate adds the `prism-host` entry point in `prism/team/host.py`, HTTPS team sessions in the unified workspace, project-access management, a per-service Connections page and persisted worker heartbeats. Team mode disables the local scanner bootstrap. The practice launcher identifies its separate store. CI trials retain a per-step transcript with line, exit status, skipped steps and fixed PASS/FAIL/SKIP output markers. Arbitrary scripts' stdout and stderr are excluded from saved evidence.

Worker claims, shared samples and manual observations use bounded database transactions. The source request occurs between transactions. The commit checks the grant, source or worker claim again. Repository operations and notification dispatch serialize their respective provider work independently of database reads. Interrupted source slots remain gaps. Notification retries reuse the incident ID. The owner-controlled repository connection and opt-in alert/inventory providers remain separate from connecting Prometheus.

## Installed results

| Scenario | Observation | Result |
| --- | --- | --- |
| Local scan and fix | Native workflow check identified the blocker and source line. Folder and ZIP uploads went through the workspace route. Empty submissions and invalid ZIPs produced an error and zero runs. A source correction resolved the baseline. The real paired scan exercised 16 CLI commands. | PASS |
| Incomplete coverage | Missing tools and unavailable evidence stayed visible. The School report showed 16/16 image targets completed alongside 17 discovery gaps and partial overall coverage. | PASS |
| Large saved result | A disposable copy of the actual 2,028-item School report retained the selected occurrence and filter on grouped page 2 of 76, exported all 2,028 items, and left the source bytes unchanged. | PASS |
| CI trial | Real Bash using a stand-in for Docker transport emitted FAIL, exited 7, and rendered the failure and safe output. Correction produced PASS and one verified resolution. Unsupported syntax stayed unverified. A separate real Docker CLI scan returned INCOMPLETE, exit 3, with the runner unavailable. | PASS for shell and comparison; UNVERIFIED for the container run |
| Shared review | The production application bridge accepted two independent secure-cookie sessions. The reviewer opened the approved export after the scanner directory was moved offline. Revocation and switching to a foreign account denied subsequent direct access. Separate handoff tests preserved private notes and required fresh consent after an assignee change. | PASS for installed application routes; UNVERIFIED for two devices |
| Connections | Real parser and DB, injected transport for direct and Grafana query responses. Owner add/test/edit/disable/resume/remove, prior source IDs, read-only reviewer access, destination-bound credential checks, empty/multiple/stale series, failed fetches and no-fetch saved views exercised. | PASS with fixture transport |
| Scheduled delivery | Collector retry, two node identities, interrupted deliveries, replay and uncovered intervals passed. A controlled-clock overdue heartbeat returned 503. The installed worker restarted on the restored store and readiness returned 200. | PASS with fixture sources; UNVERIFIED for live supervised collection |
| Restore | Cold backup and restore into a fresh directory preserved membership, schedule state, original and updated sources, historical timeout evidence and the exact shared JSON. Other-workspace access remained denied. Phase 8→candidate upgrade and rollback, seven pilot artifacts, original signed BLOCK, linked PASS and combined collection restore passed. | PASS |
| Application regressions | 16/16 targeted workspace tests. Full installed discovery passed 200/203. Each of the three remaining runtime tests failed at listener setup. Wheel acceptance passed 31/35. Three provider stand-in checks and UI health require loopback. | PASS for independent checks; UNVERIFIED for listener-dependent behavior |
| Browser and live monitoring | Installed TLS launch on 127.0.0.1:18643 returned exit 1 at bind. The private scanner browser driver also stopped before rendering. Docker Compose validated the disposable metrics definitions, but Docker daemon access was denied. No fresh Chrome screenshots, live Prometheus/Grafana samples or two-device results were obtained. | UNVERIFIED |

[Actual exit codes](evidence/exits.txt) · [Regression failures](evidence/regression.txt) · [Reader timing and restore](evidence/singlehost.log) · [Worker restart](evidence/worker-restart.log) · [Installed gateway](evidence/gateway.log) · [Real paired scanners](evidence/phase2.log) · [Large report](evidence/large.log) · [TLS startup](evidence/https-start.log)

### SQLite capacity decision

One synthetic deployment, one scheduled source taking two seconds to time out, one confirmed shared report and four concurrent reader threads. Forty authenticated full report-page reads completed during each timeout. Run one measured **4.29 ms median, 65.93 ms maximum**. Run two measured **5.75 ms median, 355.15 ms maximum**. These timings include application rendering, authentication and SQLite on this host. They exclude transport and browser rendering. SQLite on local disk is sufficient for this measured workload. The test does not establish a larger fleet limit, sustained write throughput or network latency.

## Build and reproduce

From the checkout root, these commands recreate the clean copy and fresh install. The verification run supplied offline `PIP_FIND_LINKS` and `PIP_NO_INDEX=1`.

```sh
repo=$(pwd -P)
work=$(mktemp -d)
rsync -a --exclude '*.egg-info' --exclude __pycache__ src tests fixtures tools README.md pyproject.toml "$work/release/"
python3.13 -m venv "$work/product"
py="$work/product/bin/python"
(cd "$work" && SOURCE_DATE_EPOCH=1798156800 "$py" -m pip wheel --no-deps release/ -w "$work")
"$py" -m pip install "$work/prism_platform-0.15.0rc1-py3-none-any.whl" playwright
"$py" -m pip check
shasum -a 256 -c docs/single-host/wheel.sha256
bash docs/single-host/test-installed.sh
```

The installed test driver records individual exit codes and continues through independent suites. Set `SCHOOL_REPORT` to the original report.json and `LEGACY_PYTHON` to an isolated interpreter with the 0.10.0rc1 wheel to include those cases. The legacy harness compares all incident content under the page's main element across the UI redesign. JSON/PDF, same-version restored HTML and rollback outputs retain full-byte comparisons. No operator DB or private report is modified by these tests.

## Open host checks

Use a disposable private host with Chrome, an available loopback listener, OpenSSL and a local Docker engine. Pre-provision `ubuntu:24.04`, `prom/prometheus:v3.2.1` and `grafana/grafana:11.5.2`. The fixture uses loopback ports 19090 and 13000. The HTTPS browser gate uses 18643 and a temporary certificate; its worker pause targets only the fixture child.

```sh
bash docs/single-host/retest.sh scanner  # folder/ZIP, cancellation, invalid input, role navigation at two widths
bash docs/single-host/retest.sh team     # actual HTTPS server, Prometheus and Grafana, heartbeat interruption, restart
bash docs/single-host/retest.sh ci       # private scanner, hosted handoff and actual Docker failing/fixed job
bash docs/single-host/test-installed.sh # runtime, HTTP fixtures and installed-wheel regressions
```

For the private-network gate, follow [team installation](START.md) with the real private interface and a trusted certificate. Sign in as owner on one device, preview the audience and handoff, approve, then stop the private scanner. On a second device sign in as the reviewer and open the returned HTTPS report link. Compare the revision, decision, approved correction and location. Revoke the reviewer, reload the direct export, and verify access is denied. Record the two-device outcome and the real collector request and heartbeat evidence before release approval.
