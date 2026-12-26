# From a change to a verified recovery

```mermaid
flowchart TD
  A["Choose private use or configure a team destination"] --> B["Choose folder, ZIP or local path"]
  B --> C["Select checks, environment policy and optional baseline"]
  C --> D["Run BLACKBOX and save the decision and coverage"]
  D --> E{"What needs attention?"}
  E -->|Confirmed issue| F["Review location, evidence and suggested fix"]
  E -->|Coverage gap| G["Inspect missing tool, input or target"]
  F --> H["Correct the input and rerun against the baseline"]
  G --> H
  H --> I["Inspect new, persistent, resolved and unverified findings"]
  D --> J["Optionally run a supported CI job in local Docker"]
  J -->|Failed step| F
  D --> K["Preview and approve a team handoff"]
  K --> L["Review release or infrastructure change"]
  L --> M["Register the deployed revision and artifact"]
  M --> N["Observe service on demand or enable a schedule"]
  N --> O["Acknowledge an incident and collect fresh recovery evidence"]
  O --> P["Review a recovery drill, objectives and handback"]
  P --> Q["Retain the reviewed evidence for governance"]
```

**Read the decision and coverage together.** A confirmed blocker can coexist with incomplete checks. A rerun can verify a correction only when it has comparable evidence. Teams can also start from a registered service or a recovery plan independently of the scan workflow.
