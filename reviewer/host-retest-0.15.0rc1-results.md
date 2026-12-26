# PRISM 0.15.0rc1 single-host release gates — 2026-12-26

## Outcome

**Hold sign-off. Neither gate closed.**

| Gate | Result |
|---|---|
| 1a. `bash docs/single-host/retest.sh all` | **Exit 1.** Scanner Chrome at 1280 and 375 px passed. The Docker CI journey passed. The team TLS browser test **failed at both widths**. |
| 1b. `bash docs/single-host/test-installed.sh` | **Exit 0.** All 15 steps passed. Installed discovery passed 203/203 and wheel acceptance passed 35/35. |
| 2. Team access from a second device | **Not run.** Gate 1 failed first, no second device was available, and the team's private CA and certificate are not on this host. |

**Cause of the team browser failure:** the metrics fixture never becomes reachable from the host. The compose file
combines `ports:` with `networks: default: internal: true`, and Docker on this host does not publish those ports. The
test times out waiting for `prometheus · On demand`, so live Prometheus and Grafana reads, the worker interruption
and recovery, the restart and the revocation were not exercised in Chrome.

No source, test, compose or wheel file was changed.

## Identity

- **Wheel:** `dist/prism_platform-0.15.0rc1-py3-none-any.whl`
- **SHA-256:** `fd2e09c1af6bccf64d4c356c75ef90004e61d37dd07c55a6d0b9b22f54163936`. Both drivers' `shasum -c` checks
  printed OK.
- **Images pulled as requested:**
  - `ubuntu:24.04` (541f4bc68ba6)
  - `prom/prometheus:v3.2.1` (6927e0919a14)
  - `grafana/grafana:11.5.2` (8b37a2f028f1)
- **Host:** Apple Silicon macOS with Docker 29.9.2, Chrome and Python 3.13.

## Gate 1a: retest (`docs/single-host/host-retest-0.15.0rc1/retest/`)

The run directory was `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.sIYiiD5tGu`.

| Step | Exit | Observed |
|---|---:|---|
| scanner-1280 | 0 | Private scan, BLOCK, share, and the reviewer's read on the same origin, before and after restart |
| scanner-375 | 0 | The same journey at 375 px |
| ci | 0 | `PASS Chrome onboarding, exact team upload, Docker step failure and verified correction`, using real Docker with `ubuntu:24.04` |
| **team-1280** | **1** | `TimeoutError` waiting for heading `prometheus · On demand` |
| **team-375** | **1** | The same timeout |
| **exit** | **1** | |

Screenshots retained: `first-use`, `first-review` and `restart-review` at both widths. The team test captured no
screenshot because it stopped before the first connection.

### Why the team steps failed

The evidence is in `metrics-port-repro.txt`. With the submitted compose file, brought up again under a separate
project name:

- The network reports `internal: true`.
- Both containers are up, but their ports show as `9090/tcp` and `3000/tcp`, with no host mapping.
- Nothing listens on host ports 19090 or 13000. `curl` from the host gets no response.
- Inside its container, Prometheus reports `Prometheus Server is Ready`.

The test connects to `http://127.0.0.1:19090` and `http://127.0.0.1:13000`, as `deploy/local/metrics/compose.yaml`
documents. Those addresses are unreachable, so **Test and connect** never produces the "On demand" state.

**Suggested fix:** keep the fixture reachable from the host while keeping the containers isolated. For example, put
Prometheus and Grafana on a non-internal network that is still bound only to `127.0.0.1`. Or run the test against the
container addresses directly. Then rerun `bash docs/single-host/retest.sh all`.

## Gate 1b: installed suite (`docs/single-host/host-retest-0.15.0rc1/installed/`)

The run directory was `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.i1QNM4Axvl`.

| Step | Exit | Observed |
|---|---:|---|
| version | 0 | `prism 0.15.0rc1` |
| installed | 0 | **203/203 OK** (the earlier restricted run: 200/203) |
| wheel | 0 | **35 passed, 0 failed** (the earlier restricted run: 31/35) |
| team_gateway | 0 | Installed ASGI gateway, secure session cookies, authorized shared JSON with the scanner offline, immediate revocation, switch to a foreign account denied |
| singlehost | 0 | Restored audience, schedules, source versions, timeout history and an identical export |
| phase4 to phase8, phase7_delivery, collector_edges, gap_replay | 0 each | PASS |
| phase2, phase3 | 0 each | Real scanners: 15 observations and 13 review items; Gitleaks 8.30.1 |
| **exit** | **0** | |

These results are from application handlers and fixtures. They do not replace the failed browser, live-monitoring
and second-device checks.

## Gate 2: second device

Not performed. It needs:
- a team host started with `prism-host` on the private interface, here `192.168.1.12`
- a certificate for a private DNS name, issued by a CA that the second device trusts
- the second device itself, signed in as the reviewer over that network

The checklist is in `docs/single-host/RESULTS.md`. None of these are available in this session, and starting a
network listener on the LAN was not part of gate 1.

## Retained evidence

- **Retest:** `exit-codes.txt` (with `retest_exit=1`), the five step logs, the scanner launcher logs, the TLS host
  setup logs, the six screenshots, `driver-transcript.log` and `metrics-port-repro.txt`.
- **Installed:** `exit-codes.txt` (with `installed_exit=0`), all 15 step logs and `driver-transcript.log`.
- **Safety:**
  - The private operator link line was removed from the launcher logs.
  - All 34 retained files were scanned. None contains a token- or key-like string or the Phase 4 private fixture
    marker.
  - Team databases, TLS keys and certificates were not retained.
  - The metrics containers were removed by the driver, and none were left running.
  - Nothing was pushed or published, no license was chosen, and AI provider keys were empty. Your UI on 8501 was not
    touched.
