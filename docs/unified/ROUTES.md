# Entry points and acceptance expectations

| Existing workflow | Unified destination | Existing links or controls |
|---|---|---|
| Local BLACKBOX scan and saved runs | /scans | Folder and ZIP pickers, manual path, policy, baseline, checks, rerun, triage, sharing and advice preview. /?run=ID opens /scans/ID. |
| Team report list | /reviews | /r/ID, /export, /approvals and /action under that report retain their contracts. |
| Plan / manifest | /infrastructure | Local infrastructure review, saved changes and shared change approvals. |
| SENTINEL | /services | /s/ID observes once on open. /s/ID/saved reads stored evidence. /s/ID/refresh remains explicit. |
| SRE | /incidents | /i/ID retains the incident timeline, acknowledgement and recovery-conditioned close. |
| Recovery | /recovery | /recovery/plans/ID and /recovery/runs/ID retain versioned reports, linked retests and revision-specific exports. |
| Team home and operator provisioning | / and /signin | prism-team commands and its separately deployable team-only server remain supported. |

First installed slice: a private operator opens Overview, runs a native local scan without credentials, returns to Overview and sees that run. Services and Recovery provide sign-in and provisioning guidance. A previously provisioned reviewer sees their own project on the same origin. Neither visit uploads a report or requests observations.

## Compatibility and boundaries

The unified launcher defaults to 127.0.0.1:8501. Its health probe remains /_stcore/health. The private link from the launcher establishes operator access, then redirects to the ordinary bookmarkable URL. The team sign-in page uses a personal token and a separate project grant. Downloads under /r and /recovery/runs use the original handlers and authorization checks.

The server renders navigation around the team handlers with a request-local page context. Private scan screens call the same scan, finding, policy, comparison, triage and preview services as the CLI. The standalone Streamlit entry point remains available to existing scripts. The standalone team server remains team-only. Neither an extra server nor a proxy is required for the unified launch.
