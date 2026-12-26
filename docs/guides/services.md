# SENTINEL service review

In the unified candidate, launch `prism ui` and select **Services**. [Installation and first sign-in](../unified/FIRST-RUN.md).

Install the local wheel on the team host. Existing team databases keep their projects, memberships, reports and approvals. SENTINEL adds deployment and observation tables when the team site opens.

```sh
python3.13 -m venv /tmp/prism-sentinel
/tmp/prism-sentinel/bin/pip install dist/prism_platform-0.14.0rc2-py3-none-any.whl
export PATH="/tmp/prism-sentinel/bin:$PATH"
export PRISM_TEAM_DB=/absolute/private/path/team.db
```

### Connect a metrics endpoint from the owner screen

Open the service’s **Collection schedules** page as its project owner. In the local demo, restart with `fixtures/telemetry/try_sentinel.py --owner` using the project Python interpreter. In **Connect monitoring endpoint**, choose one of the following.

| Provider | Server address example | Additional setting |
| --- | --- | --- |
| Prometheus | `http://127.0.0.1:9090` on the PRISM host, or a remote HTTPS origin | Enter a metric exposed by the query API. |
| Grafana | `http://127.0.0.1:3000` on the PRISM host, or a remote HTTPS origin | Enter the UID of its Prometheus-compatible data source. |

Enter a unique source name, metric and unit. For a first connectivity signal, try `up` with unit `status` and the exact **Job** and **Instance** labels from Prometheus. A value of 1 means that scrape succeeded. Application latency or error rates need their own metrics. Leaving the two labels blank uses the registered deployment’s service, environment and digest. Each selector must identify one series.

Allow the PRISM host and any shared worker to reach the endpoint on its configured port over your local or private network. For Grafana, Grafana also needs connectivity to its Prometheus data source. Use the server origin as the address. Dashboard URLs, application metrics exposition pages and Grafana installations under a URL subpath are unsupported here.

For an authenticated endpoint, set a read-only bearer token in a host environment variable such as `PRISM_MONITOR_CHECKOUT`, and set `PRISM_MONITOR_CHECKOUT_ORIGIN` to the exact HTTPS origin, for example `https://grafana.example.com`. Start PRISM and its worker with those settings. Enter only the token variable name in the form. The Grafana account needs query access to the selected data source. [Grafana data source API](https://grafana.com/docs/grafana/latest/developer-resources/api-reference/http-api/api-legacy/data_source/)

**Test and connect** queries the endpoint and saves the first successful reading. Open **Saved evidence** to inspect it. To collect over time, enable **shared** collection for that source and run a shared worker against the same database. For the practice demo, run the following from the project directory in a second terminal and leave both terminals open.

```sh
.prism-start/venv/bin/prism-worker --db .prism-start/sentinel-demo/demo.db --id practice-worker
```

### Register the running deployment

Use the existing team provisioning and sharing workflow to create the project, grant memberships, approve an upload and get its shared report ID. On the team host, copy the example config. Set its workspace, project, service, environment, immutable image digest and deployed commit. Set `report` to the shared report ID for that artifact or to JSON null for an unknown association. Enter only sources authorized for that service. [Team setup](team.md) · [Example config](../../fixtures/phase6/service.example.json)

With the project owner's team token in `PRISM_TEAM_TOKEN`, run the following. The first command prints DEPLOYMENT_ID. The optional probe checks one source and prints its outcome and completion time. A probe failure returns exit 4. It leaves the visit history and alert cursor intact.

```sh
prism-team register-service /absolute/path/service.json
prism-team test-source DEPLOYMENT_ID rate
prism-team serve --port 8610 --origin http://127.0.0.1:8610
```

The owner attests the relationship between the deployed digest and scan. PRISM checks the saved report's project and exact Git revision, and prevents reusing a previously bound scan for another digest of the same service/environment. It does not independently attest an image build. Registration supersedes the previous deployment for that service/environment. Its old URL retains its evidence. Re-registering starts a separate observation history, including when connection settings change. A new scan upload alone cannot change a deployed association.

### Review the service

Sign in to the team site using your own team token and open the service from **SENTINEL services**. Open and **Refresh** each fetch once per configured source. **Saved evidence** opens the last results without contacting a provider. Expanding **Recent saved observations** is local to the page. The site has no background poller. Revoking project membership removes access to the listing, fetching and saved views. Project owners can connect metrics endpoints in Collection schedules or register sources from the operator console.

Each attempt records service, environment, deployment ID, digest, commit, shared and local scan IDs when known, source ID, requested interval, fetch completion time, freshness and observation. A failed request keeps the last good value, source time and covered interval. A source with no successful observation shows unavailable. An observation older than five minutes is marked stale at fetch. The page also flags observations that aged past five minutes by the time of viewing. Browser display uses UTC. The most recent 100 attempt records are expandable; all attempts remain in the team database. Fetches are synchronous and serialized by the local SQLite transaction. This candidate is intended for a small team service.

### Monitoring source interfaces

Use an HTTPS origin without a path, query or embedded credentials. Loopback HTTP supports local credential-free fixtures. An optional `credential_env` names a host variable starting with `PRISM_MONITOR_` that supplies a read-only bearer token over HTTPS. Provision a least-privilege source account scoped to the permitted service. Only the variable name is stored in configuration. Configure the environment for the server and the operator probe. Application pages and observation records omit the credential, raw responses and transport error details. The client disables proxy forwarding and redirects, issues GET requests, uses a two-second socket timeout and reads at most 256 KiB per response. Up to eight named source connections are supported per deployment.

**Prometheus.** Configure `kind=prometheus`, a metric name and its display unit. For a derived signal such as requests/s, expose a recording rule with that unit. The server constructs an instant query at visit time using a five-minute range selector with exact `service`, `environment` and `digest` labels. It requires exactly one matching series with a finite float sample. The observation time is the returned sample timestamp. Empty, ambiguous, warning or malformed responses count as failed fetches. [Prometheus HTTP API](https://prometheus.io/docs/prometheus/latest/querying/api/) · [Range vector selectors](https://prometheus.io/docs/prometheus/latest/querying/basics/)

**Alert sources.** PRISM defines a small read-only JSON interface for an alert gateway. Configure `kind=active-alerts` for GET `/v1/alerts/active`, or `kind=alert-history` for GET `/v1/alerts/history`. Both receive URL-encoded service, environment, digest and UTC until. History also receives since. The response echoes the scope, reports `complete: true`, its source observation time and up to 500 named alerts. Each has a name, state and UTC event time. Active responses contain firing alerts only and cover one observation instant. An empty array has that same coverage limit.

For history, include the actual start and end of the complete returned interval and every firing and resolved transition in (start, end]. Times must include an offset. The first request starts at registration. The cursor advances only to the end of a successful complete response. A failed request leaves the previous cursor intact. Later retention start produces a visible permanent gap; an uncovered suffix remains pending until a later visit. A partial response with `complete: false` leaves coverage unverified. Example for a history-capable gateway:

```json
{"scope":{"service":"checkout","environment":"production","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"complete":true,"observed_at":"2027-01-01T12:08:00Z","start":"2027-01-01T12:01:00Z","end":"2027-01-01T12:08:00Z","alerts":[{"name":"QueueHigh","state":"firing","at":"2027-01-01T12:02:00Z"},{"name":"QueueHigh","state":"resolved","at":"2027-01-01T12:03:30Z"}]}
```

Run `prism-team test-source DEPLOYMENT_ID SOURCE_ID` for each authorized source, then open the service page to persist the first observation. The included alert fixture implements this gateway contract. A provider with a different alert API requires a compatible gateway.
