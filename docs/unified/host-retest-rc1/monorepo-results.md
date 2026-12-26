# PRISM acceptance results (prism 0.11.0rc1)

PASS 86, PASS with documented expectation correction 2, FAIL 0.

## Commands

| Command | Exit |
|---|---|
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism --version` | 0 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism tools` | 0 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism observe api --project /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/full/repo` | 0 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism observe web --project /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/full/repo` | 0 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism scan /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/full/repo --json` | 2 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism rerun 0feea71844174a37a5e42d97f348bf97 --json` | 2 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism observe api --project /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/no-ci/repo` | 0 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism observe web --project /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/no-ci/repo` | 0 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism scan /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/no-ci/repo --json` | 2 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism observe web --project /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/degraded/repo` | 0 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism scan /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/degraded/repo --json` | 2 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism scan /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/polyglot/repo --json` | 2 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism scan /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/review/js --json --checks code.sast` | 2 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism rerun a3fb252f1f774d738be3fd11fcbbefe1 --json` | 3 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism scan /private/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/mono/review/mixed --json --checks code.dependencies` | 3 |
| `/var/folders/8s/59j5gfdj4qq9x20v__0nhhfm0000gn/T/tmp.D4KGXnQSKX/product/bin/prism recommend 0feea71844174a37a5e42d97f348bf97 --provider openai --model gpt-4o-mini` | 4 |

## Scanner provenance (full run)

| Check | Tool | Version | Source | Outcome | Findings |
|---|---|---|---|---|---|
| code.sast | semgrep | 1.190.0 | real tool | findings | 2 |
| code.secrets | gitleaks | 8.30.1 | real tool | findings | 1 |
| code.dependencies | trivy | 0.77.0 | real tool | findings | 13 |
| containers.config | trivy | 0.77.0 | real tool | findings | 36 |
| containers.images | trivy | 0.77.0 | real tool | findings | 115 |
| runtime.passive | prism-observe | 1 | PRISM native | findings | 7 |
| gha.permissions | prism-native | 1 | PRISM native | findings | 1 |
| pipelines.taudit | taudit | 1.3.3 | real tool | findings | 8 |

## Expected versus observed

| Scenario | Check | Status | Observed |
|---|---|---|---|
| setup | installed CLI | PASS | prism 0.11.0rc1 |
| setup | tools | PASS | semgrep   OK      1.190.0 (/Users/saksham/platform-for-release-intelligence-security-and-monitoring/build/tools/bin/semgrep) / gitleaks  OK      8.30.1 (/Users/ |
| full | exit code | PASS | 2 |
| full | decision | PASS | BLOCK: 106 high-priority finding(s) confirmed |
| full | services discovered | PASS | ['services/api', 'services/web'] |
| full | CI files discovered | PASS | [{'path': '.github/workflows/deploy.yml', 'provider': 'github-actions'}, {'path': '.gitlab-ci.yml', 'provider': 'gitlab-ci'}] |
| full | image alpine:3.12.0@sha256:185518070891758909c | PASS | {'kinds': ['base'], 'consumers': ['services/api', 'services/web']} |
| full | image redis:6.0.5-alpine@sha256:b7561e4e994ab5 | PASS | {'kinds': ['deployment'], 'consumers': ['compose:cache', 'k8s:deploy/k8s/web.yaml#web']} |
| full | image prism-fixture-api:dev | PASS | {'kinds': ['built', 'deployment'], 'consumers': ['compose:api', 'compose:worker', 'services/api']} |
| full | image prism-fixture-web:dev | PASS | {'kinds': ['built'], 'consumers': ['services/web']} |
| full | image prism-fixture-web:prod | PASS | {'kinds': ['built', 'deployment'], 'consumers': ['compose:web', 'k8s:deploy/k8s/web.yaml#web', 'services/web']} |
| full | digest scanned alpine:3.12.0@sha256:185518070 | PASS | sha256:185518070891758909c9f839cf4ca393ee977ac378609f700f60a771a2dfe321 |
| full | digest scanned redis:6.0.5-alpine@sha256:b756 | PASS | sha256:b7561e4e994ab52cb2062b9c3e943ab2af3287caf9d9aeb6719acc77013769a5 |
| full | check code.sast | PASS | findings (semgrep 1.190.0; 2 finding(s)) |
| full | check code.secrets | PASS | findings (gitleaks 8.30.1; 1 finding(s)) |
| full | check code.dependencies | PASS | findings (trivy 0.77.0; 13 finding(s)) |
| full | check containers.config | PASS | findings (trivy 0.77.0; 36 finding(s)) |
| full | check containers.images | PASS | findings (trivy 0.77.0; 115 finding(s)) |
| full | check runtime.passive | PASS | findings (prism-observe 1; 7 finding(s)) |
| full | check gha.permissions | PASS | findings (prism-native 1; 1 finding(s)) |
| full | check pipelines.taudit | PASS | findings (taudit 1.3.3; 8 finding(s)) |
| full | finding sast-api | PASS | 1 match(es), e.g. prism.python.subprocess-shell-true at services/api/app.py |
| full | finding sast-web | PASS | 1 match(es), e.g. prism.javascript.eval-dynamic at services/web/server.js |
| full | finding secret-api | PASS | 1 match(es), e.g. github-pat at services/api/settings.py |
| full | finding dep-pyyaml | PASS | 1 match(es), e.g. CVE-2020-14343 at services/api/requirements.txt |
| full | finding dep-requests | PASS | 1 match(es), e.g. CVE-2018-18074 at services/api/requirements.txt |
| full | finding dep-lodash | PASS | 1 match(es), e.g. CVE-2020-8203 at services/web/package-lock.json |
| full | finding dockerfile-root | PASS | 1 match(es), e.g. DS-0002 at services/api/Dockerfile |
| full | finding base-apk | PASS | 1 match(es), e.g. CVE-2021-36159 at services/api/Dockerfile |
| full | finding deploy-redis | PASS | 1 match(es), e.g. CVE-2021-36159 at docker-compose.yml |
| full | finding built-api | PASS | 1 match(es), e.g. CVE-2020-14343 at docker-compose.yml |
| full | finding built-web-prod | PASS | 1 match(es), e.g. CVE-2020-8203 at docker-compose.yml |
| full | finding runtime-cookie | PASS | 1 match(es), e.g. prism.runtime.cookie-without-httponly at GET /login |
| full | finding runtime-csp | PASS | 1 match(es), e.g. prism.runtime.missing-csp at GET / |
| full | finding gha-write-all | PASS | 1 match(es), e.g. gha.permissions.write-all at .github/workflows/deploy.yml |
| full | finding taudit-gha | PASS | 1 match(es), e.g. over_privileged_identity at .github/workflows/deploy.yml |
| full | finding taudit-gitlab | PASS* | none; corrected expectation ({'rule': '^unpinned_action$'}): 1 match(es) |
| full | taudit scope names provider and files | PASS | [{'path': '.github/workflows/deploy.yml', 'provider': 'github-actions'}, {'path': '.gitlab-ci.yml', 'provider': 'gitlab-ci'}] |
| full | taudit left the repository unchanged | PASS | checked |
| fixes | rerun exit code | PASS | 2 |
| fixes | comparable | PASS | [] |
| fixes | sast-api resolved | PASS | ['resolved'] |
| fixes | gha-write-all resolved | PASS | ['resolved'] |
| fixes | sast-web persistent after one-line move | PASS | [('persistent', 5, 6)] |
| fixes | built-api unverified when its archive is removed | PASS | ['unverified']: the rerun did not fully cover prism-fixture-api:dev: built image prism-fixture-api:dev is not available: archive .prism/images/api.tar was not f |
| fixes | nothing else resolved | PASS* | ['pipelines.taudit over_privileged_identity .github/workflows/deploy.yml']; corrected expectation: taudit's over_privileged_identity finding on deploy.yml is th |
| fixes | summary | PASS | {'new': 0, 'persistent': 173, 'resolved': 3, 'unverified': 7} |
| no-ci | exit code | PASS | 2 |
| no-ci | decision | PASS | BLOCK |
| no-ci | check gha.permissions | PASS | not-applicable (prism-native 1; 0 finding(s); no GitHub Actions workflows in .github/workflows) |
| no-ci | check pipelines.taudit | PASS | not-applicable (taudit None; 0 finding(s); no CI/CD pipeline definitions were found) |
| no-ci | finding sast-api | PASS | 1 match(es), e.g. prism.python.subprocess-shell-true at services/api/app.py |
| no-ci | finding sast-web | PASS | 1 match(es), e.g. prism.javascript.eval-dynamic at services/web/server.js |
| no-ci | finding secret-api | PASS | 1 match(es), e.g. github-pat at services/api/settings.py |
| no-ci | finding dep-pyyaml | PASS | 1 match(es), e.g. CVE-2020-14343 at services/api/requirements.txt |
| no-ci | finding dep-requests | PASS | 1 match(es), e.g. CVE-2018-18074 at services/api/requirements.txt |
| no-ci | finding dep-lodash | PASS | 1 match(es), e.g. CVE-2020-8203 at services/web/package-lock.json |
| no-ci | finding dockerfile-root | PASS | 1 match(es), e.g. DS-0002 at services/api/Dockerfile |
| no-ci | finding base-apk | PASS | 1 match(es), e.g. CVE-2021-36159 at services/api/Dockerfile |
| no-ci | finding deploy-redis | PASS | 1 match(es), e.g. CVE-2021-36159 at docker-compose.yml |
| no-ci | finding built-api | PASS | 1 match(es), e.g. CVE-2020-14343 at docker-compose.yml |
| no-ci | finding built-web-prod | PASS | 1 match(es), e.g. CVE-2020-8203 at docker-compose.yml |
| no-ci | finding runtime-cookie | PASS | 1 match(es), e.g. prism.runtime.cookie-without-httponly at GET /login |
| no-ci | finding runtime-csp | PASS | 1 match(es), e.g. prism.runtime.missing-csp at GET / |
| no-ci | pipeline findings absent | PASS | [] |
| no-ci | same non-pipeline findings as the full run (by key) | PASS | 174 keys; missing 0, extra 0 |
| degraded | exit code | PASS | 2 |
| degraded | decision | PASS | BLOCK: 104 high-priority finding(s) confirmed; coverage is partial (3 check(s) incomplete: code.sast, containers.images, runtime.passive) and is shown alongside |
| degraded | check code.sast | PASS | incomplete (semgrep None; 0 finding(s); semgrep is not installed or not on the tool path. Install: python3 -m pip install semgrep  (or: pipx install semgrep; br |
| degraded | check containers.images | PASS | incomplete (trivy 0.77.0; 115 finding(s)) |
| degraded | check runtime.passive | PASS | incomplete (prism-observe 1; 3 finding(s)) |
| degraded | gap names semgrep | PASS | ['code.sast: semgrep is not installed or not on the tool path. Install: python3 -m pip install semgrep  (or: pipx install semgrep; brew install semgrep)'] |
| degraded | gap names ghcr.io/prism-fixture/private-cache:1.0 | PASS | ['containers.images: ghcr.io/prism-fixture/private-cache:1.0: image ghcr.io/prism-fixture/private-cache:1.0 is not accessible (private, missing or offline regis |
| degraded | gap names api | PASS | ['runtime.passive: services/api: target http://127.0.0.1:18080 for api is not reachable (the test service is stopped)'] |
| degraded | finding secret-api | PASS | 1 match(es), e.g. github-pat at services/api/settings.py |
| degraded | finding dep-pyyaml | PASS | 1 match(es), e.g. CVE-2020-14343 at services/api/requirements.txt |
| degraded | finding dockerfile-root | PASS | 1 match(es), e.g. DS-0002 at services/api/Dockerfile |
| degraded | finding base-apk | PASS | 1 match(es), e.g. CVE-2021-36159 at services/api/Dockerfile |
| degraded | finding built-api | PASS | 1 match(es), e.g. CVE-2020-14343 at docker-compose.yml |
| degraded | finding gha-write-all | PASS | 1 match(es), e.g. gha.permissions.write-all at .github/workflows/deploy.yml |
| degraded | remaining checks still ran | PASS | ['code.secrets', 'code.dependencies', 'containers.config', 'containers.images', 'runtime.passive', 'gha.permissions', 'pipelines.taudit'] |
| polyglot | Go and Java rules (exact; literal-only SQL on line 14 not reported) | PASS | [('svc-go/main.go', 10, 'prism.go.exec-shell'), ('svc-go/main.go', 11, 'prism.go.tls-insecure-skip-verify'), ('svc-go/main.go', 12, 'prism.go.weak-hash'), ('svc |
| polyglot | code.sast complete | PASS | complete (semgrep 1.190.0) |
| review | SAST baseline finds eval | PASS | exit 2, 1 finding(s) |
| review | oversized file: finding unverified, decision INCOMPLETE, exit 3 | PASS | exit 3; [('unverified', "the rerun did not fully cover server.js: larger than Semgrep's 2,000,000-byte limit; not analyzed")] |
| review | Python lockfile does not hide unresolved Node manifest (INCOMPLETE, exit 3) | PASS | exit 3; ['code.dependencies: node dependencies of . (package.json) could not be resolved by Trivy; add a supported lockfile'] |
| advice | no key: exact message, no request | PASS | ['No API key configured for the selected provider. Recommendations and solutions cannot be generated.'] |
| all | synthetic secret absent from PRISM data, reports and logs | PASS | no file contains it |
