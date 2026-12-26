# Start PRISM

Install the candidate and launch it from the operator machine.

```sh
python3.13 -m venv ~/.venvs/prism
~/.venvs/prism/bin/pip install ./dist/prism_platform-0.14.0rc2-py3-none-any.whl
source ~/.venvs/prism/bin/activate
prism ui
```

Overview opens at the loopback origin on port 8501. Select **Continue to scan** to save your setup, choose the checks, then **Choose folder** or **Choose ZIP**. The browser opens the device’s file chooser. Select a folder or ZIP, check its name on the form and click **Run scan**. PRISM deletes its temporary upload after the scan. For repeatable scans of a live checkout, enter its local path instead. Image findings are grouped by image, package and advisory. Select an occurrence to inspect its evidence, save triage, verify a fix or preview a teammate handoff. Filters and exports cover the full set of matching findings. Open **Policy, environment and baseline** before scanning to apply a policy. **Rerun and verify against this scan** records a new run and compares its evidence with the original. For Terraform and Kubernetes choose **Infrastructure** and supply its policy and environment.

Use the store-specific launcher command printed by `prism scan` or `prism show` to open a saved report on an available port, or bookmark its /scans/ID page. With `--no-browser`, open the private operator link printed to the terminal. Keep this link private. Browser sessions expire after 12 hours and end on server restart. Reopen the launcher link for local access. The private local report store still uses PRISM_HOME (default ~/.prism).

## Scan tools in the development checkout

If this checkout already has provisioned scanners in `build/tools/bin` and the advisory database in `build/trivy-cache`, launch the UI from the repository root with:

```sh
export PRISM_TOOLS_PATH="$PWD/build/tools/bin"
export PRISM_TRIVY_CACHE="$PWD/build/trivy-cache"
.venv/bin/prism tools
.venv/bin/prism ui
```

For inputs containing large files, set `PRISM_SECRET_MAX_FILE_MB` to a positive integer before launching. The default is 10 MB per file. PRISM records the selected limit in the secret check’s scope and reports skipped files as coverage gaps.

## Team access

Open **Team access**. The operator provisions identities against the same database used by the launcher. The default database is ~/.prism-team/team.db. To reopen another existing store, set PRISM_TEAM_DB in the shell used for both commands, or pass the same database path to `prism ui --db PATH` and `prism-team --db PATH …`.

```sh
prism-team person alice
prism-team project release widget example/widget
prism-team grant release widget alice owner
prism-team person ben
prism-team grant release widget ben reviewer
```

Each person command prints a token for that person. Deliver it privately. Running the command again explicitly rotates that person's token. An existing member enters their token at **Team access**. The header shows their identity, workspace, project and role. Use **Team access** to switch projects or sign out. A token by itself grants no filesystem access. Give a reviewer the ordinary report URL. For access from another machine, a team operator can provide a secured SSH tunnel to the same loopback address and port. Each reviewer opens the normal URL in their own browser.

In a private scan, **Share with a project** gives the exact project mapping command. Run it once for the uploader. Select **Preview shared report**, inspect the bytes and destination, then **Approve and share** or **Cancel**. Local findings exports include triage notes. The team export uses the approved projection. Advice uses its own provider preview and confirmation.

## Resume work

- **Release reviews** opens shared decisions, PR heads and workflow attempts. **Refresh PR** polls the selected PR. Publishing and rerunning require an authorized action.
- **Infrastructure** lists shared changes and their approval history. A local operator can also scan a plan or manifest here.
- **Services** opens stored evidence or explicitly observes the running deployment. Register a deployment using `prism-team register-service CONFIG.json` with the owner's PRISM_TEAM_TOKEN. Use `prism-team test-source DEPLOYMENT SOURCE` for an explicit connection test.
- **Incidents** opens evidence, acknowledgement and recovery-conditioned closure.
- **Recovery** opens approved plan versions, drills, reviewed misses, linked retests, and revision-specific PDF and JSON downloads.
- **Governance** opens the selected project’s pilot register, audit, and signed reviews. [Pilot setup](../guides/governance.md)
- **Services → Collection schedules** manages opt-in collection. Run `prism-worker` with the same `PRISM_TEAM_DB` as the UI. [Collection setup](../guides/collection.md)

Stop the workspace with Ctrl+C. For a busy port, use `prism ui --port 8502`. A team database error at startup leaves private scanning available and shows how to reopen team storage. Existing team-only deployments can still use `prism-team serve`.

## BLACKBOX before deployment

On Overview choose **Private on this computer** or **Share with a hosted PRISM team**. Enter an optional OpenAI or Anthropic model ID and API key, then **Continue to scan**. Keys entered in setup stay in server memory for that private session. A configured provider environment variable also works. Open **Get model guidance for this finding** to inspect and approve the redacted request. The selected finding always shows its available scanner guidance offline.

For a hosted team, use the HTTPS origin of a PRISM team service your operator has provisioned, plus the workspace, project and repository registered there. Keep the raw source and private report locally. On the result page use **Preview cloud upload** to inspect the exact team summary, then enter the destination's uploader token and approve. The team operator must map the scan's local project ID to that uploader and repository with `prism-team map WORKSPACE PROJECT ACTOR LOCAL_ID` on the destination. Remote team members open the returned shared URL using their own credentials.

Under **CI/CD verification**, select **Check CI/CD and run a local trial**. A path-based review carries its source path forward. For a device upload, select the folder or ZIP again. The initial CI checks analyze definitions, permissions and local references. For a trusted project, explicitly select **Run supported Bash jobs in local Docker** to execute independent GitHub Actions Ubuntu jobs. Provision the matching image in your Docker engine first, for example `docker pull ubuntu:24.04` for `ubuntu-24.04` or `ubuntu-latest`. Initial checkout loads inventoried regular files. Each job uses a disposable container with no network. Missing runner prerequisites, unsupported actions, matrices and other provider-specific behavior are reported as unverified. A failed step records the workflow, job, line and exit code. Give important steps a stable unique name or ID so a successful rerun can verify the same step.

To exercise the full journey on a host with Chrome, Playwright in the checkout virtual environment, a local Docker engine and the ubuntu:24.04 image, run:

```sh
.venv/bin/python tests/acceptance/blackbox_journey.py
```

The test uses two loopback services, a synthetic project and disposable storage. SENTINEL remains available under Services for post-deployment observation.
