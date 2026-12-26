# Unified workspace candidates

## 0.11.0rc2 · Browser form fix

RC1's real Chrome host run exposed rejected form submissions. RC2 inherits the team site's `Referrer-Policy: same-origin` header on workspace responses. The only changed files inside the packaged `prism/` tree are the version and `ui/workspace.py`. The host, origin, session, CSRF and authorization checks retain their RC1 behavior.

Two independent clean wheel builds produced SHA-256 `3d7eeb88fc93f211253eb28207a5cdb06872c3769cdcd05132e7bdea14f18675`. Seven installed workspace and Phase 4 integration tests passed, as did the installed access fixture. The new sign-in header test failed against RC1 and passed against RC2. It checks refusal of null and foreign origins and an invalid CSRF token, followed by successful same-origin sign-in. The Chrome journey now also navigates from Overview to Infrastructure and Incidents at desktop and narrow widths. [RC2 wheel](../../dist/prism_platform-0.11.0rc2-py3-none-any.whl)

**Host gate open.** Run `bash docs/unified/host-retest.sh all` from the submission root on a loopback-capable Mac with Chrome and the driver prerequisites. The local attempt verified the wheel hash and stopped during Playwright installation. A direct loopback bind also failed with PermissionError. Retain the exit codes and desktop and narrow browser evidence for independent review.

## 0.11.0rc1 · Original handoff

`prism ui` opens Overview and serves all seven destinations on one loopback origin. A private operator can scan immediately. Team members sign in with a personal token and select a project. The desktop and narrow-width browser gates remain **UNVERIFIED** on this host. Independent review and release-owner sign-off are pending.

[Wheel](../../dist/prism_platform-0.11.0rc1-py3-none-any.whl) · [First run](FIRST-RUN.md) · [Route and control map](ROUTES.md)

**Wheel SHA-256** `1525f97ff601413455c123f7daaed9ea7a8dcfd6071685721b9f1454b1d853e3`

## Implementation and scope

The launcher runs a single threaded-request WSGI server. A request-local HTML shell adds navigation to the existing authenticated report, deployment, incident and recovery handlers. Private scan screens call the shared scan service, rerun comparison, triage store and outbound preview functions. Opening Overview or a destination index reads saved records. Opening a service for observation and choosing Refresh retain the Phase 6 fetch contract.

The operator link establishes local filesystem access. Team identity, membership and roles are checked on requests involving shared data. Rotating a token invalidates its use in an existing browser session. Preview approval is bound to the local run, destination, payload and session. Local sessions expire after twelve hours or a server restart. Reopen the launcher link for private scans or sign in to resume a shared bookmark.

The previous team-only server, direct Streamlit app, CLI commands, report formats and revision-specific downloads are still supported. The candidate opens the existing team database in place using the phase services. Historical JSON and PDF revisions remain available through their existing URLs.

## Installed results

| Gate | Status | Observed |
|---|---|---|
| First installed slice | PASS at the application handler | Fresh private scan, return to Overview, Services and Recovery setup, and existing-database sign-in passed before the remaining controls were added. [Slice test](evidence/first-installed-slice.log) |
| Final installed workspace | PASS at the application handler | Private folder and ZIP scans used the real native checker with the desktop picker mocked. A correction resolved the finding. Preview cancellation made zero uploads. A private triage note appeared in the local CSV and was absent from the outbound preview. A changed advice request made zero provider calls. [Installed tests](evidence/installed-workspace.log) |
| Roles, bookmarks and rotation | PASS at the application handler | A guest was prompted to sign in and returned to the requested report. A reviewer switched projects, followed an authorized bookmark and reopened the matching index. Revocation, rotation and foreign-project export denial passed. [Access evidence](evidence/unified-access.log) |
| Scanner regression | PASS | Real Semgrep 1.190.0, Gitleaks 8.30.1, Trivy 0.77.0 and taudit 1.3.3. The folder and ZIP fixture produced 15 observations and 13 review items. The policy sequence was PASS → BLOCK → PASS. [Phase 2](evidence/phase2.log) · [Phase 3](evidence/phase3.log) |
| Release and infrastructure reviews | PASS with stand-ins | The unified handlers preserved head ordering, check and rerun identities, lost-response reconciliation and change-bound approval. An unauthorized action caused zero provider calls. Alice uploaded, Ben reviewed and Eve belonged to another workspace. Terraform/Kubernetes parity, redaction and approval reopening passed. [Release records](evidence/release-results.json) · [Infrastructure](evidence/phase5.log) |
| Services and incidents | PASS with controlled sources | The running deployment selected its associated scan despite a newer report. Service tests recorded nine transport calls. The backup fixture made eight requests and recorded two initial notifications. Ben acknowledged both incidents. Stale recovery evidence prevented closure, fresh evidence allowed closure, and closed records reopened after restart. Fleet refreshes made 32 fixture requests. [Service results](evidence/phase6.log) · [Incidents and evidence IDs](evidence/incident-results.json) |
| Recovery | PASS with the isolated orders application | Original `46576712e2184047aaffff0889d8eebe` retained revision 2, RTO 47/60 minutes PASS and RPO 18/15 minutes MISS. Retest `64d372ee2ce347b998759795d61ccc4f` reached RPO 5/15 minutes PASS. Its page links back to the original. Separate installed processes for Alice and Ben reopened identical original JSON and PDF bytes. [Recovery results](evidence/phase8.log) · [Export hashes](evidence/recovery-reopen.json) |
| Source and installed full discovery | UNVERIFIED as complete suites | Both commands exited 1. Each ran 190 tests, with 187 passing and three runtime fixture listeners denied at bind. [Source](evidence/source.log) · [Installed](evidence/installed.log) |
| Wheel acceptance and real monorepo | UNVERIFIED as complete suites | Wheel acceptance exited 1 with 31/35 passing. Three HTTP advice assertions depended on its fixture listener and one assertion required a live UI listener. The monorepo command exited 1 waiting for its first fixture service. [Wheel suite](evidence/wheel.log) · [Monorepo](evidence/monorepo.log) |
| Real Chrome, desktop and narrow | UNVERIFIED | The installed launcher exited 4 at socket.bind. A separate Playwright Chrome launch also exited 1 before a page opened. Browser sign-in, keyboard focus, responsive layout, UI actions and restart screenshots require the host retest. [Launcher](evidence/launcher.log) · [Chrome probe](evidence/chrome-probe.log) |
| Live GitHub, cloud, monitoring, advice and alerts | UNVERIFIED | No live scope or action was authorized. Checks used local scanners, isolated data, in-process transports or recording stand-ins. |

The [Overview](evidence/overview.html) and [scan result](evidence/scan.html) files are HTML responses from the installed candidate. Form secrets are replaced and the sample path is normalized. Real-browser screenshots of this candidate remain outstanding. Prior host screenshots cover earlier releases.

## Build and replay

The build ran on Apple Silicon macOS 27.0.1 with Python 3.13.17. There was no Git metadata. All 71 packaged files matched the working source and the fresh installation. A second clean build produced byte-identical output. [Identity](evidence/identity.txt) · [Source and test hashes](evidence/source.sha256)

From the submission root, the clean-build procedure is:

```sh
work=$(mktemp -d)
mkdir -p "$work/source"
rsync -a --exclude '*.egg-info' --exclude __pycache__ src README.md pyproject.toml "$work/source/"
python3.13 -m venv "$work/product"
export SOURCE_DATE_EPOCH=1798156800
"$work/product/bin/pip" wheel --no-deps "$work/source" -w "$work/dist"
"$work/product/bin/pip" install "$work"/dist/*.whl
cd "$work"
PRISM_HOME="$work/private" "$work/product/bin/prism" ui --db "$work/team.db"
```

Build, install, package-byte comparison and rebuild comparison each exited 0. Local verification used the offline dependency wheelhouse and Playwright 1.66.1 from an earlier local test environment. The independently installed PRISM wheel provided the application. The source oracle and Trivy cache came from the checkout's build fixtures. [Actual regression commands](evidence/verification-commands.txt) · [All 28 matrix exit codes](evidence/exits.txt)

The additional installed checks below each exited 0. Here `work` is the verification directory with the fresh environment and copied tests.

```sh
(cd "$work/release" && "$work/product/bin/python" -m unittest tests.integration.test_workspace -v)
(cd "$work" && product/bin/python release/tests/acceptance/unified_access.py workspace-access)
```

## Open host gates

Use a loopback-capable Apple Silicon Mac with Python 3.13, Chrome, Poppler, the source test environment, the pinned scanners, oracle and fixture caches. Run from the submission root. The driver checks the wheel hash, installs the wheel and Playwright, creates isolated data stores and records logs, exit codes and screenshots under its printed work directory.

| Retest | Command |
|---|---|
| Overview, native scan, two reviewers, denial, keyboard and responsive navigation | `bash docs/unified/host-retest.sh first-use` |
| Refresh, approval, publication, rerun, incidents, recovery, exports and restart at both widths | `bash docs/unified/host-retest.sh team-browser` |
| Source and installed regression, wheel HTTP tests and monorepo fixture listeners | `bash docs/unified/host-retest.sh regressions` |
| Full independent run | `bash docs/unified/host-retest.sh all` |

The browser driver uses the unified launcher for these gates. Screenshots include first use, signed-in review at 1280 and 375 pixels, the rejected stale-evidence close, closed incidents and reopened recovery reports. Collect those files after a successful host run. The temporary work directory also contains synthetic personal tokens and private fixture databases. Retain only reviewed evidence for distribution.
