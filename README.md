# PRISM

**Private team deployment:** [Install the team host, invite a reviewer and monitor a service](docs/single-host/START.md). Start the installed HTTPS team workspace and collector with `prism-host`. Use `prism ui --port 0` for private scans.

**New to PRISM?** [Start here: download, launch, and try your first fix](docs/START-HERE.md).

**Platform for Release Intelligence, Security and Monitoring.** `prism scan PATH` discovers a local folder or ZIP and runs every applicable check in one pass: code (SAST), secrets and dependencies; Dockerfile, deployment and image checks; passive runtime analysis of authorized local test services; and CI/CD pipeline checks. It saves one report with a single decision, lists exactly what each check covered and what it could not, and verifies fixes by rerunning and comparing. The CLI and the local UI call the same coordinator and open the same run IDs. Optional AI suggestions use the provider and model you choose, with your API key, and only after you approve the redacted evidence.

Private scans stay on the operator’s machine. Sharing a summary, handing off one finding, sending advice and executing a supported local CI trial each require a separate action.

For the scan-to-fix journey, see the [technical pilot guide](docs/unified/PILOT-JOURNEY.md). Launch the unified workspace with `prism ui`. Open **Governance** to review a project pilot and **Services → Collection schedules** to manage optional background monitoring. Use `prism-team` to provision the project and `prism-worker` to run its schedules against the same team database. [First-run and team access guide](docs/unified/FIRST-RUN.md).

## Install

```bash
python3.13 -m venv ~/.venvs/prism && ~/.venvs/prism/bin/pip install ./dist/prism_platform-0.15.0rc1-py3-none-any.whl
~/.venvs/prism/bin/prism --version
```

Requires Python 3.11 or later; use any `python3.11`, `python3.12` or `python3.13`. On macOS the system `python3` is 3.9 and pip refuses the wheel (`requires a different Python`); install a newer one with `brew install python@3.13`. The scanners are separate programs that PRISM runs when they are installed; `prism tools` shows what it found. A missing scanner makes only its checks incomplete.

| Program | Checks | Minimum | Verified | Install |
|---|---|---|---|---|
| Semgrep | code.sast | 1.50.0 | 1.190.0 | `pipx install semgrep` or `python3 -m pip install semgrep` |
| Gitleaks | code.secrets | 8.25.0 | 8.30.1 | Release archive from github.com/gitleaks/gitleaks (verify `checksums.txt`) or `brew install gitleaks` |
| Trivy | code.dependencies, containers.config, containers.images | 0.56.0 | 0.77.0 | Release archive from github.com/aquasecurity/trivy (verify `checksums.txt`) or `brew install trivy` |
| taudit | pipelines.taudit | 1.3.1 | 1.3.3 | Release archive from github.com/0ryant/taudit (verify `SHA256SUMS`); releases 1.3.1–1.3.3 are AGPL-3.0-or-later |

PRISM searches `PRISM_TOOLS_PATH`, then `$PRISM_HOME/tools/bin`, then `PATH`. Trivy advisory data lives in PRISM's own cache (`PRISM_TRIVY_CACHE`, default `$PRISM_HOME/cache/trivy`). Scans never download it; run `prism tools --update` to fetch it. Data older than 7 days (`PRISM_ADVISORY_MAX_AGE_DAYS`) is reported as a gap. Remote image scans need registry access; a local Docker or Podman CLI is used only to read images that are already built.

## Scan, inspect, fix, rerun

```bash
prism init                           # creates ~/.prism (override with PRISM_HOME)
prism tools [--update]               # scanner versions and advisory freshness
prism scan path/to/repo              # inventory, per-check outcome, gaps, findings and the run ID
prism ui --run RUN_ID                # opens the same private run on 127.0.0.1:8501
# fix something, then:
prism rerun RUN_ID                   # rescans and reports new, persistent, resolved and unverified findings
prism compare BASELINE_ID RERUN_ID
prism runs | prism show RUN_ID [--json]
```

`--checks code.sast,code.secrets` (or `PRISM_CHECKS`) limits a scan to some checks; a rerun uses the same selection.

### Managing many findings

```bash
prism findings RUN_ID --hide build/ --hide fixtures/ --priority high    # filter; the folder summary suggests --hide values
prism findings RUN_ID --check code.sast --sort location --detail        # evidence, fix, note and key per finding
prism findings RUN_ID --search CVE-2020 --format csv > findings.csv     # or --format json; --limit N
prism triage RUN_ID 12 15 --set accepted-risk --note "vendored, tracked upstream"
prism triage RUN_ID --check containers.images --all-matching --set in-progress
prism findings RUN_ID --status open                                     # what is left to review
```

Filters (`--priority`, `--check`, `--status`, `--hide`, `--search`) and sorting work the same way on the Findings tab of the UI. Triage labels (open, in progress, accepted risk, false positive) and notes are kept per project under `$PRISM_HOME/triage/`, keyed by review item and contributing finding keys, so they carry over to reruns and are shared by the CLI and the UI. They never change a decision or an exit code, and are never sent to an AI provider; only a rerun shows that a finding is fixed.

Exit codes: 0 PASS, 1 REVIEW, 2 BLOCK, 3 INCOMPLETE, 4 command error. Precedence is BLOCK (any confirmed high-priority finding), then INCOMPLETE (any applicable check that did not complete), then REVIEW, then PASS. Blockers and gaps are shown together.

## What is checked

| Stage | Check | What it reads |
|---|---|---|
| Discovery | inventory | Services (each directory with a manifest or Dockerfile), languages, manifests and lockfiles, Dockerfiles and variants, Compose and Kubernetes manifests, referenced images, CI files. Exclusions and unreadable paths are listed. |
| Code | code.sast | Semgrep with PRISM's own rules for Python, JavaScript/TypeScript, Go and Java. Other languages are listed as not covered. Every eligible file Semgrep did not scan is recorded: files over 2 MB, parse failures and files excluded by a repository `.semgrepignore` are coverage gaps; files on Semgrep's built-in ignore list (tests, minified and vendored code) are listed as excluded. |
| Code | code.secrets | Gitleaks over the working tree. PRISM reads the raw JSON through a bounded pipe and discards scanner diagnostics. Files over 10 MB are coverage gaps. |
| Code | code.dependencies | Trivy over manifests and lockfiles. Coverage is tracked per service and ecosystem, so a resolved Python lockfile does not cover an unresolved `package.json`. |
| Containers | containers.config | Trivy misconfiguration checks for Dockerfiles, Compose and Kubernetes manifests. |
| Containers | containers.images | Trivy image scans of base images (FROM), deployment images (Compose, Kubernetes) and built images. Records the digest scanned and every consumer; base-layer vulnerabilities are not repeated for built images. |
| Runtime | runtime.passive | Traffic recorded by `prism observe` for services named in prism.toml. |
| Pipelines | gha.permissions | PRISM's native GitHub Actions token-permission resolution (file, job and line). |
| Pipelines | pipelines.taudit | taudit over GitHub Actions, GitLab CI, Azure Pipelines and Bitbucket Pipelines. Jenkins and CircleCI files are listed as not covered. |

A repository without CI files still gets every other check; the pipeline checks are reported as not applicable. The full contract is in [docs/release-0.3/report-contract.md](docs/release-0.3/report-contract.md).

### Built images and runtime services (prism.toml)

PRISM does not build images or start services. Point it at what you have built and at test services you run yourself:

```toml
[images]
platform = "linux/arm64"                 # platform your images are built for (default linux/amd64)

[[images.built]]
dockerfile = "services/api/Dockerfile"
image = "myapp-api:dev"                  # read from a local Docker/Podman engine
archive = ".prism/images/api.tar"        # or from a `docker save` archive

[[runtime.services]]
name = "api"
service = "services/api"
target = "http://127.0.0.1:8080"         # loopback http(s) only
```

Base and deployment images are scanned for `platform`. Set it to the platform of your built images (for example `linux/arm64` for images built by Docker Desktop on Apple silicon); otherwise their base layers cannot be matched and base-image vulnerabilities are listed under each built image as well, which the report points out in a note. With Docker Desktop, PRISM reads built images through the socket of the active Docker context; it never follows a remote context.

Then run your normal tests through the recording proxy and scan:

```bash
prism observe api --project path/to/repo     # prints a local proxy URL; send test traffic there, Ctrl+C to stop
prism scan path/to/repo
```

The proxy records method, path without query string, status and selected response headers. For cookies it records names and attributes only. It never records bodies, request headers or cookie values. URLs found in source files are never used as targets. A service that exposes a port without a configured target, a stopped target and a target with no recorded traffic are each reported as a gap.

## Recommendations and solutions

```bash
export OPENAI_API_KEY=...            # or ANTHROPIC_API_KEY
prism recommend RUN_ID --provider openai --model MODEL_ID          # preview only; prints an approval token
prism recommend RUN_ID --provider openai --model MODEL_ID --send --approve TOKEN
```

Without the selected provider's key, both interfaces show: "No API key configured for the selected provider. Recommendations and solutions cannot be generated." No request is made and scanning is unaffected. The provider receives only check IDs, validated rule IDs, PRISM rule titles, priorities, severities and fixed category values. It never receives file paths, package or image names, endpoints, messages, source, secret values or run IDs. Keys are read from the environment or the current Streamlit session and are never stored. Suggestions are not findings; only a rerun can verify a fix.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/python -m unittest discover -s tests -t .     # deterministic; scanners are replaced by tests/fakes
tests/end_to_end/wheel_acceptance.sh                     # wheel from a clean copy; native check, advice and UI
python tests/acceptance/run_acceptance.py --prism VENV/bin/prism --tools DIR --trivy-cache DIR --work DIR --out DIR
```

The last command runs the installed CLI with the real scanners against `fixtures/repositories/monorepo` and compares the results with `fixtures/reports/monorepo-expected.json`. Image archives for the fixture are assembled by `fixtures/tools/build_image_archives.py`.

Notices and scanner terms: [src/prism/THIRD_PARTY_NOTICES.md](src/prism/THIRD_PARTY_NOTICES.md) and [src/prism/blackbox/PROVENANCE.md](src/prism/blackbox/PROVENANCE.md). [Product documentation](docs/README.md). PRISM's own license has not been decided; do not publish.

Deno dependency inputs (`deno.json`, `deno.jsonc` and `deno.lock`) are recorded as skipped dependency targets. Each carries a named coverage gap, including in mixed-ecosystem projects.

For pip requirements files, PRISM checks each declaration against the exact package and version Trivy reported. Ranges, unassessed pins and unverified pip directives leave the file partially covered. Earlier findings in that file stay unverified until a complete rerun supplies fix evidence.

### Review a folder or ZIP

In the Streamlit sidebar, select the checks you want and click **Choose folder** or **Choose ZIP**. Confirming a selection in the desktop dialog starts the scan and opens its saved report. Cancel to return without scanning. You can also use **Enter a path manually** or run `prism scan PATH`. An archive with one non-hidden enclosing directory uses that directory as the project root. Otherwise paths start at the archive root. Top-level Finder metadata is ignored. PRISM skips internal symbolic links and rejects escaping links, special files, conflicting paths and encrypted members. Extraction uses a private temporary directory. The default limits are 100,000 entries, 256 MiB per file and 2 GiB total expanded data. Positive integer overrides are `PRISM_ZIP_MAX_ENTRIES`, `PRISM_ZIP_MAX_FILE_BYTES` and `PRISM_ZIP_MAX_TOTAL_BYTES`.

Use `prism findings RUN_ID --detail` to inspect the ordered review items and each contributing observation. The native GitHub Actions check and taudit can corroborate the same write-all grant on the same workflow job. The report ranks priority first, then confidence, severity, check, location and key. A missing scanner can reduce confidence while a confirmed high-priority item still blocks. Accepted risk is a local annotation. Use `prism rerun RUN_ID` to verify a change. Keep the original input available. A changed ZIP without comparable Git history requires a new baseline. For projects without Git history, scan the same working directory before and after editing to verify fixes.

If a detected secret appears in the source path, the saved run redacts the path. For a sensitive ZIP filename in a safe parent directory, rerun looks up the original archive by its path fingerprint. If the location cannot be recovered privately, PRISM reports the gap and preserves the baseline.

### Evaluate a revision for an environment

Select a checked-out working tree or a ZIP snapshot. In the sidebar, open **Revision and environment policy** to enter the local policy path, target environment and optional baseline or snapshot digest. Then choose the folder or ZIP as usual. The CLI supports the same inputs.

```sh
prism scan PATH --policy fixtures/phase3/policy.json --environment production
prism scan PATH --policy fixtures/phase3/policy.json --environment development --baseline RUN_ID
prism rerun RUN_ID
prism show RUN_ID --json
prism ui --run RUN_ID
```

The policy run records the actual inventory snapshot and available Git HEAD. Use `--snapshot SHA256` to require a particular scanned inventory. A rerun evaluates the saved policy document at the current time. For deterministic replay use `--evaluated-at 2027-01-01T00:00:00Z` on scan or rerun. See the [policy format and reference scope](docs/guides/policy.md).

### Share a report with your team

Open a saved run in the local UI and expand **Share with team**. Choose the team origin, workspace, project and mapped repository, then preview the exact JSON. **Approve and upload** sends that preview. A reviewer signs into the separate team site with their own token. Repository owners can connect a scoped GitHub App installation or use the local deterministic stand-in. [Team setup, roles and commands](docs/guides/team.md)

## Infrastructure review

Open an existing Terraform plan JSON or Kubernetes manifest with a local environment policy.

```sh
prism scan fixtures/phase5/inputs/plan.json --policy fixtures/phase5/policy.json --environment production
prism scan fixtures/phase5/inputs --infrastructure --policy fixtures/phase5/policy.json --environment production --inventory-config fixtures/phase5/inventory.json
```

In the workspace, select **Infrastructure**, enter the policy and environment, and choose a plan, manifest, folder or ZIP. The offline review shows the resource, action, owner and required approver. The example inventory is synthetic. See [infrastructure review and approval](docs/guides/infrastructure.md).

SENTINEL adds deployment-specific service pages to the team site. Register a production artifact with its shared scan and permitted monitoring sources, then open the service or select Refresh to capture evidence. See the [SENTINEL setup and interface contracts](docs/guides/services.md).

The [SRE operations guide](docs/guides/incidents.md) covers backup deadlines, objective windows, capacity trends, systems observations and incident acknowledgement and recovery.

[Recovery management](docs/guides/recovery.md) adds approved workload plans, isolated orders restores, independently measured RTO and RPO, and project-restricted drill and incident reports.
