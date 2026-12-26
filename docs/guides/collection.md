# Enable continuous collection for one service

Install the candidate on the team host. Choose the same private database for the workspace and the worker. Use a disposable copy of an existing database for candidate evaluation.

```sh
python3.13 -m venv /tmp/prism10-product
source /tmp/prism10-product/bin/activate
python -m pip install dist/prism_platform-0.14.0rc2-py3-none-any.whl
export PRISM_TEAM_DB="$HOME/.prism-team/team.db"
prism ui
```

Create the team account and grant project access using [first-run setup](../unified/FIRST-RUN.md). An operator can set a personal token deadline explicitly, for example `prism-team person alice --expires 2030-01-02T00:00:00Z`. This command rotates Alice's existing token. Register the running deployment, its artifact and permitted sources using [SENTINEL service registration](services.md). Source authentication uses the existing read-only connection. Supply its named `PRISM_MONITOR_…` variable to the worker on the team host if required.

1. Sign in as project owner. Open **Services → saved evidence → Collection schedules**. Choose the source, **shared** placement and an interval from 60 to 86,400 seconds. Click **Enable collection**. The schedule starts due immediately. Reviewers can inspect the schedule and audit.
2. Start the following process in a second terminal using the same environment. Leave it running while browsers are closed. To integrate with an existing process supervisor, invoke the same executable with the same database and credential environment.
3. Reopen **Collection schedules** to inspect the next due time, worker identity, checkpoint, sample key, source time, delivery time and gaps. Open **Saved observations** to inspect the parsed evidence and incident links. Neither page polls the source.
4. Click **Disable collection** to stop new scheduled polls. Service **Open and observe** and **Refresh** continue to request the deployment's configured sources. Re-registration creates a new deployment that requires its own schedule.

```sh
/tmp/prism10-product/bin/prism-worker --db "$HOME/.prism-team/team.db" --id team-host
# A single pass for a supervisor or diagnostic
/tmp/prism10-product/bin/prism-worker --db "$HOME/.prism-team/team.db" --id team-host --once
```

## What a checkpoint means

The host worker wakes every five seconds. Each shared source has one due cursor across worker processes. SQLite serializes the grant check, source request, sample staging and cursor advance. Slow sources can delay other operations against that store. Phase 6 applies its two-second socket timeout and 256 KiB response ceiling. An interrupted read before staging may be attempted again. A committed sample retains its key across delivery attempts. Inserting the timeline row, evaluating the incident and recording its evidence share a transaction. The next transaction records acknowledgement. Notifications use the Phase 7 incident ID and the receiver's idempotency contract.

Each lane holds at most one undelivered sample. Timeline insertion permits three attempts. A later tick marks exhausted work abandoned and records the missing slot. After an outage, the worker samples the most recent due slot and records skipped slots as a half-open UTC interval. A stored failure retains its fetch time. The last successful source timestamp is shown separately. Receipt time and repeated delivery do not establish retrospective coverage. Source history, when supplied, has its own coverage window. The schedule page lists the latest 32 receipts, gaps and audit events per source.

Project membership, active deployment, current enabling credential and expiry are checked before host polling and at node lease/submit. Revocation, rotation or expiry pauses new work. A new owner can disable the old schedule and enable it under their own grant. A request already authorized and in flight can finish. An owner sees the last change and reviewer-visible audit in the project. The audit, schedule metadata, sample keys, UTC timestamps and incident references persist. Scheduled observation bodies expire 24 hours after fetch. The worker or an authorized saved-evidence, incident or schedule read clears expired bodies and preserves an unavailable evidence record. An offline copy of the database and OS backups require operator-managed retention. Existing manual evidence keeps its existing lifecycle.

## Collect a node-local metric

Use **node** only for a registered Prometheus matrix source on loopback. The endpoint must be reachable in the collector pod's own network namespace, for example via an exporter sidecar. The selected metric, unit, labels, service, deployment and interval come from the owner-approved schedule. Node collection supports credential-free loopback exporters. The separate team connection uses TLS and a per-node capability. Keep a host worker running to recover pending central deliveries.

Build the [collector image](../../deploy/collector/Dockerfile) with the candidate wheel in its build context. Install the image on the chosen nodes. Provide an HTTPS team endpoint with the existing Site mounted at its root, a trusted CA, and routing to the authenticated `POST /collector` endpoint. The manifest uses `https://prism-team.prism-monitoring.svc:8443`. For the collector credential, an owner explicitly enrolls each node on the team host.

```sh
umask 077
mkdir -p private-keys
# PRISM_TEAM_TOKEN is the current owner's token on the team host.
prism-worker --db "$PRISM_TEAM_DB" --enroll "$SCHEDULE_ID" --node "$NODE_NAME" > "private-keys/$NODE_NAME"
```

Prepare namespace `prism-monitoring`, secret `prism-node-keys` keyed by Kubernetes node name and ConfigMap `prism-trust` containing `ca.pem`. Label only approved nodes `prism-collection=enabled`. Each pod mounts the key for its assigned node. The server binds that key to a single schedule and node. Rotation or re-enabling requires fresh provisioning and pod restart for a projected subpath. Use separate manifests and distinct keys for separate node schedules. Restrict cluster permissions to deploy or edit these pods and read their secret.

Apply [daemonset.yaml](../../deploy/collector/daemonset.yaml) on the authorized cluster after configuring the local exporter. The selected interval is enforced centrally. The agent requests a lease every five seconds, keeps at most one normalized pending metric, and makes up to three submission attempts. A lease lasts 30 seconds. The bounded emptyDir survives container restart within the pod. Pod replacement can lose pending work. The next lease records a missing interval. The manifest requests 10 mCPU and 48 MiB, caps the container at 100 mCPU and 128 MiB, and limits the spool to 1 MiB.

For a complete disposable rehearsal with its own HTTPS service and node-specific sidecars, use `bash host-retest.sh integrated-cluster` from the submission root on a Docker/kind host. The driver uses a fresh kubeconfig and a uniquely named cluster. It verifies one shared source request and two node-local requests and removes the cluster on exit.
