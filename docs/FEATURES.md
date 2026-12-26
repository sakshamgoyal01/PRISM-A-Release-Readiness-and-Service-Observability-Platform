# PRISM feature list

**Version 0.14.0rc2 · Phases 1–10**

PRISM covers the release lifecycle in one workspace. **BLACKBOX** helps developers answer “What blocks this release, where is it, and did my fix work?” **SENTINEL** helps operators answer “What is deployed, how healthy is it, and what evidence shows it recovered?” Shared reviews, infrastructure approvals, and governance connect the two.

## BLACKBOX · Before deployment

| Feature | What a user can do |
| --- | --- |
| Private or team workflow | Start with a private local scan or configure a team destination. Select an optional AI provider and model. Scanning works without a team account or API key. |
| Folder, ZIP, and revision selection | Choose a folder or ZIP from the device, or enter a local path. Select checks, an environment policy, and an optional baseline. Record the scanned snapshot and available Git revision. |
| Discovery and scan readiness | Inventory nested services, languages, manifests, lockfiles, Dockerfiles, deployment files, images, and pipelines. Check scanner availability and advisory freshness before launch, then see which check is running. |
| Code, secret, and dependency scanning | Run Semgrep rules for Python, JavaScript/TypeScript, Go, and Java. Detect secrets with Gitleaks and redact matched values. Use Trivy to identify affected package versions and advisories, with coverage tracked per service and ecosystem. |
| Container and deployment checks | Review Dockerfiles, Compose files, and Kubernetes manifests for configuration issues. Scan base, deployment, and built images. Trace a finding to its image digest, affected package, and consuming services. |
| Passive runtime checks | Record test traffic for an explicitly configured local service. Review observed endpoints, status codes, and selected response-header or cookie attributes. Missing traffic appears as a coverage gap. |
| CI/CD analysis and local trials | Check GitHub Actions permissions, job overrides, and local action or script references. Audit GitHub Actions, GitLab CI, Azure Pipelines, and Bitbucket Pipelines with taudit. For supported GitHub Actions Bash jobs, opt into a local Docker trial, see the failing step and exit code, correct it, and rerun. |
| Release policy and decisions | Apply a versioned environment policy and scoped, expiring waivers. Each run produces **PASS**, **REVIEW**, **BLOCK**, or **INCOMPLETE**. A confirmed blocker and an incomplete check can appear together. |
| Findings review and fixes | See what blocked release and what to fix first. Inspect the file, line, job, resource, or package alongside the evidence, priority rationale, confidence, and suggested correction. Filter, search, sort, and group findings while retaining individual occurrences. |
| Triage, advice, and exports | Mark findings open, in progress, accepted risk, or false positive. Keep private notes across reruns and export JSON or CSV. Optionally preview and approve redacted evidence for OpenAI or Anthropic advice. |
| Baseline comparison and fix verification | Reopen an exact saved run from the CLI or browser. Compare a rerun with its baseline and distinguish **new**, **persistent**, **resolved**, and **unverified** findings. A missing file or failed check leaves the affected fix unverified. |

## Team release and infrastructure review

| Feature | What a team can do |
| --- | --- |
| Controlled sharing and handoff | Preview the exact redacted report and destination before upload. Share a summary or assign one finding to a project member with its relative location and correction. Private triage notes stay local. |
| Project access | Use personal tokens, project roles, workspace isolation, credential rotation, and expiry. Authorized reviewers can reopen the same shared evidence after restart. |
| GitHub release review | Associate a review with a pull request and its specific head revision. Refresh PR state, publish a check, and request a rerun of failed jobs. Track the requester and execution receipt, including recovery after a lost response. |
| Infrastructure review and approval | Review Terraform plan JSON and Kubernetes manifests against environment policy. See the resource, proposed action, owner, drift evidence, and required approver. A changed production plan requires fresh approval. Scoped read-only AWS RDS observation is available when authorized. |

## SENTINEL · After deployment

| Feature | What an operator can do |
| --- | --- |
| Deployment-linked service health | Open a service and connect its environment, deployed artifact digest, commit, and release scan. See health, owner, last successful observation, and open incidents together. |
| On-demand monitoring and alert history | Fetch configured sources on page open or explicit refresh. Inspect saved evidence without another source request. See stale or unavailable data and, where the source supplies history, alerts that fired and resolved between visits. |
| SRE objectives and systems checks | Review objective attainment, error-budget burn, and capacity trends. Track backup deadlines and output freshness, plus fleet, patch, DNS, certificate, and database signals from configured sources. Insufficient evidence produces an unknown result. |
| Incident management | Track one incident per affected condition, record notifications, acknowledge it, assign follow-up ownership, and review its timeline. Closure requires fresh recovery evidence. |
| Optional continuous monitoring | Enable or disable collection per schedule. Run `prism-worker` with every browser closed. Use a shared worker for endpoints or a Kubernetes DaemonSet for node-local observations. Restart and replay preserve sample identity and prevent duplicate timeline entries. |

## Recovery and governance

| Feature | What a reviewer can do |
| --- | --- |
| Recovery plans and drills | Version and approve workload recovery plans, record owners and restore order, run supported isolated restore drills, and validate recovery through the application. |
| Recovery decisions and reports | Compare measured recovery time and data loss against the recovery time objective (RTO) and recovery point objective (RPO) independently. Hold or approve handback, assign a missed objective, link a corrective retest, and reopen the reviewed JSON and PDF after restart. |
| Governance and audit | Operate a single-workload pilot with a control register, access reviews, independent production approval, exercise receipts, retention, and signed decisions. Link a successful retest while preserving the original decision. Back up and restore pilot evidence and verify restored artifacts. |

## Verification status

The integrated host and two-node cluster gates passed. The source and installed suites passed **199/199** each, and wheel acceptance passed **35/35**. The dedicated Chrome journey verified an approved team upload, a failed Docker job step, and its correction.

Live GitHub publication, live AWS and monitoring access, external alert delivery, and a real owner-signed pilot remain separately unverified.

## Open the workspace

Run `.venv/bin/prism ui` from the project root. The main sections are **Overview**, **Scans**, **Release reviews**, **Infrastructure**, **Services**, **Incidents**, **Recovery**, and **Governance**. [First-run guide](unified/FIRST-RUN.md) · [Scan-to-fix walkthrough](unified/PILOT-JOURNEY.md)
