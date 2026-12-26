# Review operational evidence

In the unified candidate, launch `prism ui` and select **Incidents**. [Installation and first sign-in](../unified/FIRST-RUN.md).

Install the wheel on the team host. Use a private team database and the existing Phase 6 actor, membership and deployment setup. Opening the team service adds incident, evidence-reference and alert-delivery tables. Earlier saved observations remain readable. [Team setup](team.md) · [Deployment registration and credentials](services.md)

```sh
python3.13 -m venv /tmp/prism-sre
/tmp/prism-sre/bin/pip install dist/prism_platform-0.14.0rc2-py3-none-any.whl
export PATH="/tmp/prism-sre/bin:$PATH"
export PRISM_HOME="$(mktemp -d)"
export PRISM_TEAM_DB=/absolute/private/path/team.db
```

Copy the example service registration. Set the project, deployed digest, revision and saved report, and configure the permitted read-only gateway for each resource. A project owner runs the following with their own PRISM_TEAM_TOKEN on the team host. The example destination records notifications in the private team database. [Service config](../../fixtures/phase7/service.example.json)

```sh
prism-team approve-alert release widget production-oncall recording
prism-team register-service service.json
prism-team test-source DEPLOYMENT_ID orders-history
prism-team serve --port 8610 --origin http://127.0.0.1:8610
```

Open the registered service in **SENTINEL services**. Open or **Refresh** requests each configured source once. A source test probes one connection without creating evidence, opening incidents or sending notifications. **Saved evidence**, incident details, acknowledgement and closure read local records. Each result keeps the deployment, environment, resource, source, owner, fetch time, source observation time, window and assessed state. A failed fetch keeps earlier evidence and marks the current assessment unknown. An observation older than five minutes at fetch cannot open an incident.

### Configure the operational gateway

The adapter issues GET `/v1/operations` on a configured HTTPS origin or a credential-free loopback HTTP origin. Configure an optional host-only bearer credential using Phase 6's `credential_env`. Each source has `kind`, `id`, `resource`, `owner` and `origin`. The query carries service, environment, artifact digest, resource, kind, since and until. The response must echo the four-field scope and kind, a boolean complete flag, and UTC start, end and observed_at timestamps. Coverage must end by the source observation time. The source timestamp must be no later than the requested evaluation time. Configure up to eight sources per deployment. The service rejects duplicate kind/resource combinations.

**Backup.** Set `deadline` to a daily UTC time (HH:MM) and `max_output_minutes` to the maximum age of a verified output. The query also includes the deadline timestamp and expected_run date of the most recent due run. The response echoes that date and reports completed (successful completion timestamp) and output (verified output timestamp), with JSON null for absent evidence. Complete history must cover midnight of the selected date through the source observation, including the deadline. A missing completion in that history establishes a missed deadline. A successful job whose output exceeds the age limit is actionable. Missing output evidence or partial history yields unknown. A later successful recovery can be late; the incident retains the original missed-deadline evidence.

```json
{"scope":{"service":"checkout","environment":"production","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","resource":"ledger-backup"},"kind":"backup","observed_at":"2027-01-02T02:15:00Z","start":"2027-01-02T00:00:00Z","end":"2027-01-02T02:15:00Z","complete":true,"expected_run":"2027-01-02","completed":"2027-01-02T01:58:00Z","output":"2027-01-01T02:00:00Z"}
```

**Objective and capacity.** Configure `bucket_minutes` (1–1440) and `buckets` (2–96). The end of the requested window is the latest completed UTC bucket boundary aligned to Unix time. The query includes bucket_minutes. Each response bucket represents one interval ending at its `end`. Each required end must appear exactly once. The page records the required and observed counts.

| Kind | Declaration and returned evidence | Result |
|---|---|---|
| objective | target_percent between 0 and 100 exclusive. Each bucket carries nonnegative integer successful and eligible counts. | Attainment is 100 × sum(successful) / sum(eligible). Burn is the observed error fraction divided by the allowed error fraction. Zero eligible requests or incomplete coverage yields unknown. |
| capacity | A declared unit, such as GiB. Each bucket carries its ending numeric value in that unit. | Observed hourly slope is (last − first) / elapsed hours between those two sample times. All buckets must be covered. Sparse data gives insufficient history. The slope describes the observed change. |

**Systems signals.** Each source declares a numeric `threshold` and `condition` of at-most or at-least. Return the corresponding name, unit and nonnegative numeric value. The sample end must equal observed_at. Values outside the threshold become actionable only with complete, fresh evidence.

| Kind | Name | Unit |
|---|---|---|
| host | load1 | load |
| patch | pending_updates | updates |
| dns | resolution_ms | ms |
| tls | remaining_days | days |
| database | active_connections | connections |
| access | privileged_accounts | accounts |

These interfaces consume scoped measurements from a gateway. Connecting a host, resolver, certificate inventory, identity system or database requires a separately authorized adapter exposing this contract. PRISM performs no patch installation, access changes or system remediation.

### Route, acknowledge and close

Supply the previously approved `alert_route` in the service configuration to enable initial escalation. Omitting it records incidents locally with an unconfigured escalation. For an authorized external receiver, approve a **new** destination name and its exact HTTPS origin on the team host. An optional `--credential-env PRISM_MONITOR_ALERT_SENDER` names a dedicated, scoped bearer credential. The read-only monitoring origin and alert destination are configured separately.

```sh
prism-team approve-alert WORKSPACE PROJECT DESTINATION_NAME https://approved-receiver.example --credential-env PRISM_MONITOR_ALERT_SENDER
```

The webhook receives POST `/v1/incidents` with the incident ID as Idempotency-Key. Its allowlisted JSON contains incident, w, p, service, environment, resource, symptom, opened, owner at opening and route. Require the receiver to durably deduplicate by incident ID and return JSON with that same incident and a stable receipt identifier on repeats. Pending sends retry on authorized service opens and refreshes. A lost response can cause a repeated HTTP request. The receiver's idempotency contract prevents repeated initial notifications. The recording destination enforces uniqueness in SQLite.

Repeated evidence of the same symptom shares one open incident within the workspace, project, service, environment, resource and check kind. Open **Incidents** on a service page, choose the resource and inspect its evidence timeline. A project reviewer or owner can confirm or change the follow-up owner and select **Acknowledge**. After refreshing the service, select **Close incident**. Closure checks the latest evidence inside the database transaction. It requires acknowledgement, a current deployment, an unchanged criterion, a complete healthy result, a source observation at most five minutes old that postdates the adverse evidence, and the current expected backup date or objective window. Backup output must still be fresh at closure. An incompatible re-registration cannot establish recovery for the earlier criterion. The page retains the actors, times, follow-up owner, delivery receipt and recovery evidence ID after restart.
