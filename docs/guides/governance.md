# Operate a single-workload pilot

For the integrated workspace, follow the [first-run guide](../unified/FIRST-RUN.md), then open **Governance**. The UI, operator commands and optional worker use the same team database. If you already have a pilot or service database, select it explicitly with `PRISM_TEAM_DB`. Use a disposable copy for upgrade tests. The separate team-only server remains available through `prism-team serve`.

In a fresh store, create the project and people first. Set an actual future UTC deadline for each credential.

```sh
prism-team project release widget example/widget
prism-team person alice --expires "$CREDENTIAL_DEADLINE"
prism-team person pat --expires "$CREDENTIAL_DEADLINE"
prism-team person ben --expires "$CREDENTIAL_DEADLINE"
prism-team grant release widget alice owner
prism-team grant release widget pat owner
prism-team grant release widget ben reviewer
```

Each person command prints one personal token. Reissuing it rotates the credential. A token with an expiry loses access at that instant, including requests from an established client. Existing credentials retain their configured lifetime until explicitly rotated. Keep tokens out of shared logs.

## Register and operate

1. Alice scans a real or synthetic production plan through the existing infrastructure workflow. The policy must name the independent reviewer for the change. Alice maps the checkout and approves the Phase 4 redacted sharing preview. Copy the shared report ID and the production resource's **Change key** from its team page. A production submitter cannot approve her own submission, including when a policy names her.
2. Select a **reviewed recovery report revision** for this workload in the same project. Its versioned JSON and PDF, original measurements, incident linkage and follow-up remain managed by the recovery service.
3. Acting with Pat's personal PRISM_TEAM_TOKEN, register the exact change and recovery revision.

```sh
prism-team register-pilot release widget orders alice pat ben "$SHARED_REPORT" "$CHANGE_KEY" "$RECOVERY_REPORT" 2
```

The command returns a pilot ID. Open **Governance** in the workspace, or **Pilot governance** on the team-only homepage. Project membership controls reading the register, audit, receipts and report exports. The three named actors must be distinct. A replacement production revision can be submitted by Alice on the pilot page using its new shared report and change key. Ben opens **Production approval** to approve that specific change.

4. Ben reviews the roster, including each actor's project role, expiry and effective access, and selects **Record access review**. A changed roster or unavailable required actor leaves the control blocked. Recheck controls every 30 days. An overdue production approval requires up-to-date change evidence.
5. Pat records the **sharing**, **restore** and **rollback** exercises separately. Attach a nonempty JSON object of up to 16 KiB and explicitly choose PASS or FAIL. Use measured results, evidence dates and original/restored digests. PRISM dates the receipt on arrival and computes the artifact hash. These controls are operator attestations. The approval and recovery controls read their backing records directly.
6. Ben can approve an exception for one named failed exercise on this pilot. Select the exercise, a supported justification and an absolute UTC expiry. The register shows its fingerprint, rule, owner, justification, expiry, underlying result and effective outcome. A waiver only covers an observed FAIL for that exercise. Missing, expired and overdue evidence still block. A required change approval, access review or recovery follow-up requires its own evidence.
7. Pat selects **Prepare pilot review**, then **Resume evaluation**. Preparation commits a durable operation ID. After interruption, reopen that operation from Review history and resume it. The register permits one next revision from its current parent. Ben can endorse or hold the exact saved digest and export the signed JSON. A stale unsigned decision needs a linked retest. A signed BLOCK or a reviewer's hold remains historical evidence. Operational use requires both a PASS and independent endorsement for that exact scope and revision.

## Retention and recovery

| Material | Retention for this pilot |
|---|---|
| Uploaded exercise receipt JSON | Available to current project members for 24 hours after recording. The boundary is exclusive. Direct downloads return 410 after expiry. Review and download paths purge expired bodies. Run the operator command below at the deadline on otherwise idle hosts. |
| Control events, identities and roles as recorded, dates, artifact hashes, roster reviews, exceptions, checkpoint records and signed decisions | Retained for the lifetime of the pilot store. Audit exports contain metadata. Historical decisions are dated; consult the live register for current readiness. |
| Approved redacted shared report, approval ledger, incident, recovery dataset and revision-specific reports | Retained in their original project stores for the lifetime of this pilot. The Phase 9 exercise-receipt deadline applies only to the separate pilot attachment. |
| Private scanner input, triage, local scan JSON and advice credentials | Remain on their originating machine. The team backup covers team data. Operators manage the local scanner's separate retention and backup. |
| Backup copies and manually downloaded artifacts | Private operator custody. For the synthetic pilot, destroy bundles containing exercise bodies by the earliest included receipt deadline. Newly created or restored database copies scrub bodies already expired at copy time. Remove exported private copies according to the same deadline. |

```sh
prism-team purge-pilot
prism-team --db "$PRISM_TEAM_DB" backup-pilot "$FRESH_BACKUP_DIR"
prism-team --db "$FRESH_RESTORE_DIR/team.db" restore-pilot "$FRESH_BACKUP_DIR"
prism-team --db "$FRESH_RESTORE_DIR/team.db" serve --port 18792 --origin http://127.0.0.1:18792
```

Stop writers before taking the backup. The bundle includes the team SQLite database containing the pilot artifacts, and the repository stand-in sidecar when present. Restore validates the manifest hashes, database integrity and foreign keys, and requires fresh destination files. The manifest detects accidental damage. Protect the entire bundle in trusted storage. Server expiry enforcement cannot revoke copies already downloaded by authorized users.

For an upgrade, take the pre-upgrade backup and start the candidate on a restored copy. Compare the pinned approval, incident page and recovery exports, then recheck denial with a foreign-workspace credential. For rollback, stop the candidate and restore the **pre-upgrade** backup to another fresh location. Run the previous binary against that restored state. Post-upgrade decisions belong to the candidate backup. Preserve it separately. A live deployment needs an operator-approved cutover, retention schedule and reconciliation plan.

For a stopped SQLite backup copy, inspect the earliest exercise deadline with `sqlite3 "$FRESH_BACKUP_DIR/team.db" 'SELECT min(expires) FROM pilot_events WHERE body IS NOT NULL'`. Keep separate protected backups for the retained metadata as needed.
