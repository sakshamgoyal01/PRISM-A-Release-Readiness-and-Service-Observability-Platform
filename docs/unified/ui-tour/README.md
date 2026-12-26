# PRISM workspace tour

Start the workspace with `.venv/bin/prism ui` from the repository root. The screenshots below come from Chrome running the integrated 0.14.0rc1 host tests with synthetic project data. A new workspace starts with your own scans and projects.

![Overview in Chrome](overview.png)

## Follow a change through PRISM

| Phase | Open | What to try and what to look for |
|---|---|---|
| 1 · Workflow permissions | Overview → Start a local scan | Choose a repository containing a GitHub Actions workflow. Open a finding to see the affected job, file and line. Correct it and use **Rerun and verify against this scan**. |
| 2 · Repository checks | Scans | Select a folder or ZIP and run the applicable dependency and secret checks. Inspect the finding, its priority and the coverage details for checks that could not finish. |
| 3 · Policy and baseline | Scans → Policy, environment and baseline | Choose an environment policy and an earlier run. Compare the current decision, the effect of waivers and which earlier findings are resolved or still unverified. |
| 4 · Shared release review | Private scan → Share with a project → Release reviews | Preview the redacted report and approve its destination. Sign in as an authorized reviewer to reopen the shared decision. [Shared review screenshot](review.png) |
| 5 · Infrastructure | Infrastructure | Inspect a planned resource change, its owner and required approver. Open its approval history after review. [Approval screenshot](infra.png) |
| 6 · On-demand monitoring | Services → registered service | Compare the running deployment with its scan. Select Refresh and inspect the observation time and last good value. [Service screenshot](service.png) |
| 7 · Incidents | Incidents | Open a missed or stale backup incident. Follow the acknowledgement, assigned owner and fresh evidence required for closure. [Backup jobs screenshot](incidents.png) |
| 8 · Recovery drills | Recovery | Open a reviewed drill. Compare the time to recover with the amount of data lost. Follow a missed target to its corrective action and linked retest. [Reviewed drill screenshot](recovery.png) |
| 9 · Governance | Governance | Choose a project pilot. Trace the submitted revision through independent approval, exercises and the signed review. [Reopened signed review screenshot](pilot.png) |
| 10 · Scheduled monitoring | Services → saved evidence → Collection schedules | An owner enables a schedule and runs prism-worker against the same team database. Reopen the service to see samples collected while the browser was closed. [Schedules screenshot](schedules.png) · [Narrow screen](mobile.png) |

Phases 1–3 share the scan flow. Private scanning works immediately. To explore team features with your own data, sign in under **Team access** and choose a populated project. The [first-run guide](../FIRST-RUN.md) covers creating a local owner and project.
