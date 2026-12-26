# Run PRISM for one team

Install the candidate wheel on the private team host and on any separate scanner computer. Use a dedicated Unix account, Python 3.11+ and a local disk. The example assumes your private DNS name is `prism.internal`, its private interface is `192.168.1.20`, and your existing internal CA has issued a certificate for that name. Substitute your values. Teammates and scanner computers must trust that CA and reach TCP 8443. For a private CA used by the uploader, set `SSL_CERT_FILE` to your CA bundle.

```sh
umask 077
python3.13 -m venv "$HOME/.venvs/prism-015"
. "$HOME/.venvs/prism-015/bin/activate"
python -m pip install ./dist/prism_platform-0.15.0rc1-py3-none-any.whl
prism --version
export PRISM_TEAM_DB="$HOME/prism-team/team.db"
prism-team project release orders example/orders
prism-team person alice
prism-team grant release orders alice owner
prism-team person ben
prism-host --bind 192.168.1.20 --origin https://prism.internal:8443 \
  --cert "$HOME/certs/fullchain.pem" --key "$HOME/certs/key.pem"
```

Run provisioning once. Each `person` command prints that person's token. Deliver it privately. Running it again rotates the token and invalidates prior sessions and schedule grants. Existing databases keep their records and grants. On Overview, Alice signs in at **https://prism.internal:8443/signin**, opens **Project access**, enters Ben's account, and grants **reviewer**. Ben opens that same URL on his device. Sign out in **Team access** to switch accounts. Revoke access in **Project access**. Sign-in remains project-scoped on subsequent requests, including direct export links.

## Decide, fix and share

1. On the scanner computer activate its venv and run `prism ui --port 0`. Open the **private operator link** from its terminal. In Overview choose private storage, or choose the hosted team address and enter **release**, **orders**, **example/orders**. The scanner stores its report locally in either mode. Leave the model blank. A separate approved advice preview contains rule metadata.
2. Under **Scans** use **Choose folder** or **Choose ZIP**. Cancel the device picker to leave the form alone. A server path is a separate option on the scanner computer. Select checks and use **Verify selected tools**. Missing tools, databases or unsupported inputs appear as gaps. A confirmed blocker stays visible.
3. Open **Fix first**. Read the file and line, or the image/package/advisory and its occurrences. Correct the source and choose **Verify this fix**. For an upload, select the corrected snapshot when asked. Read the baseline disposition. Lost coverage or incompatible source identity leaves the issue unverified. JSON and CSV keep the individual findings. For an intentional workflow failure and rerun use the [practice exercise](../START-HERE.md#4-try-a-job-that-actually-runs).
4. Preview the summary or a single finding handoff. Inspect the destination, audience link and exact JSON. For the first upload, run the mapping command shown in the report **on the team host using its database**. Approve with Alice's uploader credential. Ben opens the returned HTTPS link. The team copy remains available when the private scanner stops. Private triage notes stay on the scanner.

To practice separately, use `bash start.sh` from the source bundle. The **Practice demo** label identifies its isolated `.prism-start` storage. The production launcher reads only the configured team store.

## Observe a deployed service

On the team site an owner opens **Services → Register a service**. Enter the running workload's real digest and commit, the matching shared report ID or JSON null, and an empty source list to start. Example shape (replace the capitals, retaining the JSON quotes):

```json
{"service":"orders","environment":"production","digest":"sha256:64_HEX_DIGITS","commit":"40_HEX_DIGITS","report":null,"sources":[]}
```

Choose **Connect monitoring endpoint** on the service card. A direct Prometheus connection needs its base origin. A Grafana connection needs its base origin and the UID of a Prometheus data source. Use HTTPS or loopback HTTP. Supply a single metric name, a display unit, and matching target labels. For the disposable example use **up**, **status**, **job** `prism-demo`, **instance** `localhost:9090`. The collector queries a five-minute range and requires one series. `1` means that scrape succeeded, `0` means it failed. A missing series has no measured value. Leaving both target labels blank selects service, environment and digest labels instead.

**Test and connect** reads an actual sample. The team host must reach the endpoint. For a private HTTPS endpoint configure a read-only token in the host process environment, e.g. `PRISM_MONITOR_ORDERS`, and `PRISM_MONITOR_ORDERS_ORIGIN=https://metrics.internal`. Enter only the variable name in the form. Redirects and proxies are disabled. Restart the launcher after updating host environment variables. A Grafana 404 can indicate a wrong UID or proxy address. Check the displayed diagnosis and the target's scrape labels.

**Test connection** performs a new read. **Edit connection settings** tests and saves a new source version. **Disable connection** stops manual and scheduled reads for that source, **Resume on demand** allows manual reads again, and **Remove connection** archives its identity. Scheduled collection requires explicit enablement. **Saved evidence** reads storage. **Open and observe** or **Refresh** fetches. Compare sample time, last successful fetch, next due and heartbeat. An overdue heartbeat (30 seconds) warrants inspection even when a schedule says Enabled. An interval missed during an outage stays visible after collection resumes.

## Operate and recover

The private scanner and the HTTPS team service run separately. The team process serves authenticated Workspace routes via Uvicorn, supervises one shared collector from the same environment, and retries a stopped worker. SQLite stores grants, schedules, shared reports, observations and incident history. The scanner never mounts its private report store into the team UI. Optional GitHub and notification calls require explicit configured connections.

Check `curl --fail https://prism.internal:8443/readyz` for store access and a recent shared worker heartbeat. `/_stcore/health` checks the web application only. Inspect the foreground process output for listener or collector errors. Use Ctrl+C or SIGTERM to stop the host. Run the same command and database to restart. Configure your OS service manager to restart this foreground command on failure, using the installed venv's absolute `prism-host` path and the same DB and certificate paths. Keep the database on a local filesystem. POSIX operation locks serialize repository mutations and initial alert delivery across processes.

Stop the host, then run these commands with the release venv active. Choose fresh directories for each backup and restore.

```sh
prism-team --db "$PRISM_TEAM_DB" backup-pilot "$HOME/prism-backup-01"
prism-team --db "$HOME/prism-restore-01/team.db" restore-pilot "$HOME/prism-backup-01"
```

The bundle includes the team store and any companion fixture provider store. Restore validates checksums and relational integrity. Back up scanner `PRISM_HOME`, TLS material and host-managed credentials separately under the operator's access controls. For upgrade, keep the old venv, take a cold backup, restore into a fresh path and start the new venv against that path. Verify sign-in, direct report and evidence links, schedule settings and a fresh heartbeat. Stop the prior worker before collecting from the new copy. For rollback stop the new host, restart the old venv with its pre-upgrade store, and reconcile any work recorded after cutover. Never point both hosts at live endpoints during a restore test.

[CLI reference](../CLI.md) · [Service contracts](../guides/services.md) · [Verification and open gates](RESULTS.md)
