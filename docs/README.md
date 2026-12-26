# PRISM documentation

**New to PRISM?** [Start here: download, launch, and try your first fix](START-HERE.md).

PRISM (Platform for Release Intelligence, Security and Monitoring) helps a team decide whether a revision can ship, verify a correction, and follow the deployed service through incidents and recovery. These guides cover the integrated **0.14.0rc2** candidate.

## What problem does PRISM solve?

A developer can have separate reports for code, secrets, dependencies, containers and CI, yet still struggle to tell which issue blocks a release. PRISM brings findings and coverage into one saved decision. A rerun shows whether a specific issue persisted, was resolved, or still lacks evidence.

After deployment an on-call engineer needs to know which revision is running, who owns it, and whether an incident has actually recovered. PRISM links the deployed artifact to its shared review, observations, incidents and reviewed recovery evidence.

## Choose a guide

| I want to… | Start here |
| --- | --- |
| Install PRISM, open the UI, or sign in to a team | [Installation and first run](unified/FIRST-RUN.md) |
| See everything the candidate delivers | [Feature catalog](FEATURES.md) |
| Understand components, data storage and connections | [Architecture](ARCHITECTURE.md) |
| See the workflow from scan to recovery | [Product flowchart](FLOWCHART.md) |
| Review a finding, share a correction and verify the fix | [Scan-to-fix guide](unified/PILOT-JOURNEY.md) |
| Scan, triage, compare or automate from a terminal | [CLI guide](CLI.md) |
| Configure integrations, run workers or troubleshoot partial coverage | [Operator guide](OPERATIONS.md) |
| Find verification commands and release evidence | [Release verification](VERIFICATION.md) |
