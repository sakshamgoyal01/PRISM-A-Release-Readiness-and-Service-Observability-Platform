# Operator guide

**Private team deployment:** [Install the team host, invite a reviewer and monitor a service](single-host/START.md). Start the installed HTTPS team workspace and collector with `prism-host`. Use `prism ui --port 0` for private scans.

## Set up the workspace

1. Install the integrated wheel on the operator machine and launch `prism ui`. Use the private launcher link in your own browser. Keep the terminal process running. [Installation and first run](unified/FIRST-RUN.md)
2. For private use, choose a local input and optionally configure a model. For shared work, provision a team database, identities, grants and a mapped repository. Use the same `PRISM_TEAM_DB` or explicit `--db` for commands intended to operate on that store. Deliver personal tokens privately. [Team access and GitHub connection](guides/team.md)
3. Run `prism tools` and inspect readiness before scanning. Install Semgrep for code, Gitleaks for secrets, Trivy for dependencies and containers, and taudit for its supported pipeline formats. The corresponding checks disclose missing prerequisites. [Scanner requirements](../README.md#install)
4. To run a local CI trial, use a trusted project, a reachable local Docker engine and a matching Ubuntu runner image. For a workflow using `ubuntu-24.04`, provision it with `docker pull ubuntu:24.04`. Select the trial explicitly on the CI/CD page.

## Operate by task

| Task | Procedure |
| --- | --- |
| Evaluate a revision or exception | Select the environment and policy document before scanning. Review the applied rules, waiver scope and expiry in the saved decision. [Policy syntax](guides/policy.md) |
| Review infrastructure | Open **Infrastructure**, select the plan or manifest, and inspect resource, action, owner, drift and required approval. Scope any live inventory access explicitly. [Infrastructure review](guides/infrastructure.md) |
| Connect a deployed service | Register its revision, digest, shared report and permitted sources. Use **Services** to refresh or reopen saved evidence. [Service registration](guides/services.md) |
| Review an incident | Check observation time, affected resource and owner. Acknowledge the incident and collect fresh evidence before closure. [Incident and SRE procedures](guides/incidents.md) |
| Conduct a recovery drill | Select the approved workload plan, record restore and application validation, compare time and data-loss objectives, and review handback or a linked retest. [Recovery procedures](guides/recovery.md) |
| Govern a pilot | Assign distinct pilot roles, register a reviewed recovery revision and production change, and retain access reviews and signed decisions. [Pilot, backup and restore procedures](guides/governance.md) |
| Collect between visits | Enable a schedule as a project owner and run the worker against the team store. Use the node collector deployment for node-local sources. [Worker and cluster operation](guides/collection.md) |

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| A saved-run link opens the wrong workspace or port | Run the store-specific launcher command printed by `prism show RUN_ID`. Confirm `PRISM_HOME` and use `--port 0` to select an available port. |
| A scan reports partial coverage | Expand the affected check. Read the target-level reason. Missing databases, unassessed dependency versions, unsupported syntax and inaccessible images require different fixes. Reopen the new run after rerunning. |
| The dependency or image check has no advisory data | Run `prism tools --update` with network access and the same cache configuration used by the UI. |
| A CI job shows UNVERIFIED | Check Docker connectivity, runner image availability and supported workflow steps. The job's recorded reason explains whether it executed. |
| A reviewer cannot open a report | Check the team destination, token expiry, project grant, repository mapping and approved upload. Reviewers use their own credentials and shared report URL. |
| Service health is stale | Check the source timestamp, last successful observation and configured access. Reading saved evidence leaves the source untouched. |
