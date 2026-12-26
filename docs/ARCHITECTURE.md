# Architecture

PRISM ships as one Python wheel with three entry points. A private scan needs only the local application. Team review adds a project database. Scheduled monitoring adds a worker.

```mermaid
flowchart LR
  CLI["prism CLI"] --> Scan["Scan coordinator, checks and policy"]
  UI["Local browser workspace"] --> Scan
  Scan --> Tools["Native checks and external scanners"]
  Scan --> Runs["Private runs and triage"]
  Runs --> UI
  UI -->|Approved redacted upload| Team["Team service"]
  UI -->|Approved advice request| AI["Selected model provider"]
  Team --> DB["Project-scoped team records in SQLite"]
  Team -->|Explicit PR actions| GH["GitHub"]
  Team -->|On-demand read| Sources["Configured monitoring sources"]
  Worker["Optional prism-worker"] --> Sources
  Worker --> DB
```

| Component | Responsibility and implementation |
| --- | --- |
| Operator interface | The CLI and local workspace use the same scan service and run IDs. The browser launcher binds to loopback. [CLI](../src/prism/cli/main.py) · [Workspace](../src/prism/ui/workspace.py) |
| BLACKBOX | Discovers inputs, runs selected checks, normalizes evidence, evaluates policy and compares revisions. Native checks work independently of optional scanner executables. [Coordinator](../src/prism/scan/coordinator.py) · [Policy](../src/prism/policy.py) · [Comparison](../src/prism/contracts/compare.py) |
| Private storage | Saved reports and local triage live under `PRISM_HOME` (default `~/.prism`). Reopening a saved run reads its evidence. [Storage](../src/prism/storage/) |
| Team service | Handles memberships, project mappings, approved uploads, GitHub actions, infrastructure approvals and governance. The local workspace and team CLI can point to the same team database. [Team implementation](../src/prism/team/) |
| SENTINEL and recovery | Service registrations bind observations to deployments. Incidents and recovery reviews retain the evidence and actors behind decisions. [Monitoring](../src/prism/team/monitoring.py) · [Recovery](../src/prism/team/recovery/) |
| Continuous collector | A shared worker executes enabled schedules. Node-local collectors can run as a Kubernetes DaemonSet and submit scoped observations to the team service. [Worker](../src/prism/team/worker.py) · [Deployment](../deploy/collector/) |

A hosted team destination is a PRISM team service provisioned by an operator. The source checkout stays local during sharing. The operator previews the report or finding handoff and approves its destination. Model advice has its own redacted preview and approval. Private findings exports can include local triage notes.
